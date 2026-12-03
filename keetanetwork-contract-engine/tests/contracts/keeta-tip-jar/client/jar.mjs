#!/usr/bin/env node
/*
 * A client for the tip jar, written as anyone would write one: the Keeta
 * packages, the jar's address, and its interface. Nothing here needs the
 * contract's source.
 *
 *   jar.mjs deploy <keeta_tip_jar.so>   deploy a new jar; prints its address
 *   jar.mjs open                        the caller becomes the owner
 *   jar.mjs tip <KTA> <message>         tip, attaching that much KTA
 *   jar.mjs show                        print the jar (a simulated call; free)
 *   jar.mjs withdraw                    owner only: empty the jar into the owner's account
 *
 * Environment:
 *
 *   KEETA_SEED           hex seed of the account that signs (KEETA_ACCOUNT_INDEX, default 0)
 *   JAR                  the jar's address, for everything but deploy
 *   JAR_INTERFACE        the jar's interface: a file, or the URL of a contract verifier
 *                        that has verified the jar (default: ../interface.json)
 *   KEETA_NETWORK        the network (default test)
 *   KEETA_TEST_REPS      for a local network: its representatives, as JSON [{ key, api, p2p }]
 *   KEETA_SEQUENCER_URL  a sequencer to use, where the network's resolver lists none
 *
 * Instructions and results are borsh, encoded and decoded with the types the
 * interface describes (the `keeta-contract-interface` format).
 */
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { Contracts, KeetaNet } from '@keetanetwork/anchor';

/** KTA's decimal places */
const DECIMALS = 18;

// ---------------------------------------------------------------------------
// Borsh, by the interface's types. Values are plain JSON, as the explorer
// shows them: structs as objects, unit enum variants as their name and
// others as `{ Variant: value }`, integers as BigInt, addresses as `keeta_...`.
// ---------------------------------------------------------------------------

/** An address as contracts hold it: key type, key, zero padding */
const ADDRESS_LEN = 34;
const PRIMITIVES = { u8: 1, u16: 2, u32: 4, u64: 8, u128: 16, i8: 1, i16: 2, i32: 4, i64: 8, i128: 16, bool: 1, '()': 0 };

function codec(contract) {
	function definition(type) {
		if (Object.hasOwn(contract.types, type)) {
			return(contract.types[type]);
		}
		if (Object.hasOwn(PRIMITIVES, type)) {
			return({ kind: 'primitive', size: PRIMITIVES[type] });
		}
		throw(new Error(`the interface has no type ${type}`));
	}

	/** A variant or struct with nothing in it. */
	function isEmpty(type) {
		const found = definition(type);
		return((found.kind === 'struct' && found.fields.length === 0) || (found.kind === 'primitive' && found.size === 0));
	}

	function write(type, value, out) {
		const found = definition(type);
		switch (found.kind) {
			case 'primitive':
				out.push(type === 'bool' ? Buffer.from([value ? 1 : 0]) : toUint(value ?? 0, found.size));
				break;
			case 'address': {
				const raw = Buffer.from(KeetaNet.lib.Account.fromPublicKeyString(value).publicKeyAndType);
				out.push(Buffer.concat([raw, Buffer.alloc(ADDRESS_LEN - raw.length)]));
				break;
			}
			case 'struct':
				if (found.fields.every((field) => typeof field === 'object')) {
					found.fields.forEach((field) => write(field.type, value[field.name], out));
				} else if (found.fields.length === 1) {
					write(found.fields[0], value, out);
				} else {
					found.fields.forEach((field, index) => write(field, value[index], out));
				}
				break;
			case 'tuple':
				found.elements.forEach((element, index) => write(element, value[index], out));
				break;
			case 'enum': {
				const [name, inner] = typeof value === 'string' ? [value, undefined] : Object.entries(value)[0];
				const variant = found.variants.find((candidate) => candidate.name === name);
				if (variant === undefined) {
					throw(new Error(`${type} has no variant ${name}`));
				}
				out.push(toUint(variant.discriminant, found.tagWidth));
				write(variant.type, inner, out);
				break;
			}
			case 'sequence': {
				const items = found.elements === 'u8' ? Buffer.from(value, type === 'String' ? 'utf8' : undefined) : value;
				if (found.length === undefined) {
					out.push(toUint(items.length, found.lengthWidth));
				} else if (items.length !== found.length) {
					throw(new Error(`${type} holds exactly ${found.length} elements`));
				}
				if (found.elements === 'u8') {
					out.push(items);
				} else {
					items.forEach((item) => write(found.elements, item, out));
				}
				break;
			}
			default:
				throw(new Error(`${type} has an unknown kind, ${found.kind}`));
		}
	}

	function read(type, reader) {
		const take = (size) => {
			if (reader.at + size > reader.data.length) {
				throw(new Error(`the data ends inside ${type}`));
			}
			return(reader.data.subarray(reader.at, reader.at += size));
		};
		const found = definition(type);
		switch (found.kind) {
			case 'primitive': {
				const bytes = take(found.size);
				if (found.size === 0) {
					return(null);
				}
				if (type === 'bool') {
					return(bytes[0] === 1);
				}
				const value = fromUint(bytes);
				return(type.startsWith('i') ? BigInt.asIntN(found.size * 8, value) : value);
			}
			case 'address': {
				const bytes = take(ADDRESS_LEN);
				// ECDSA keys (types 0 and 6) use all 34 bytes; every other type 33.
				const rawLength = bytes[0] === 0 || bytes[0] === 6 ? 34 : 33;
				return(KeetaNet.lib.Account.fromPublicKeyAndType(Buffer.from(bytes.subarray(0, rawLength))).publicKeyString.get());
			}
			case 'struct':
				if (found.fields.every((field) => typeof field === 'object')) {
					return(Object.fromEntries(found.fields.map((field) => [field.name, read(field.type, reader)])));
				}
				return(found.fields.length === 1 ? read(found.fields[0], reader) : found.fields.map((field) => read(field, reader)));
			case 'tuple':
				return(found.elements.map((element) => read(element, reader)));
			case 'enum': {
				const discriminant = Number(fromUint(take(found.tagWidth)));
				const variant = found.variants.find((candidate) => candidate.discriminant === discriminant);
				if (variant === undefined) {
					throw(new Error(`${type} has no variant ${discriminant}`));
				}
				const inner = read(variant.type, reader);
				return(isEmpty(variant.type) ? variant.name : { [variant.name]: inner });
			}
			case 'sequence': {
				const length = found.length ?? Number(fromUint(take(found.lengthWidth)));
				if (found.elements === 'u8') {
					const bytes = take(length);
					return(type === 'String' ? bytes.toString('utf8') : bytes);
				}
				return(Array.from({ length }, () => read(found.elements, reader)));
			}
			default:
				throw(new Error(`${type} has an unknown kind, ${found.kind}`));
		}
	}

	return({
		/** `value` as borsh `type`. */
		encode(type, value) {
			const out = [];
			write(type, value, out);
			return(Buffer.concat(out));
		},
		/** All of `data`, as borsh `type`. */
		decode(type, data) {
			const reader = { data, at: 0 };
			const value = read(type, reader);
			if (reader.at !== data.length) {
				throw(new Error(`${data.length - reader.at} bytes left over after ${type}`));
			}
			return(value);
		},
		/** A state account's id: SHA-256 of its seeds (fixed bytes only, here). */
		stateId(name) {
			const account = contract.accounts.find((candidate) => candidate.name === name);
			if (account === undefined || account.seeds.some((seed) => seed.bytes === undefined)) {
				throw(new Error(`the interface has no account ${name} with fixed seeds`));
			}
			return(createHash('sha256').update(Buffer.concat(account.seeds.map((seed) => Buffer.from(seed.bytes, 'hex')))).digest('hex'));
		}
	});
}

function toUint(value, size) {
	const bytes = Buffer.alloc(size);
	let rest = BigInt.asUintN(size * 8, BigInt(value));
	for (let index = 0; index < size; index++, rest >>= 8n) {
		bytes[index] = Number(rest & 0xffn);
	}
	return(bytes);
}

function fromUint(bytes) {
	return(bytes.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n));
}

// ---------------------------------------------------------------------------
// Connecting
// ---------------------------------------------------------------------------

function env(name) {
	const value = process.env[name];
	if (value === undefined || value === '') {
		throw(new Error(`set ${name} first`));
	}
	return(value);
}

/** The signing account's client for the network. */
function userClient() {
	const account = KeetaNet.lib.Account.fromSeed(env('KEETA_SEED'), Number(process.env.KEETA_ACCOUNT_INDEX ?? '0'));
	const reps = process.env.KEETA_TEST_REPS;
	if (reps === undefined || reps === '') {
		return(KeetaNet.UserClient.fromNetwork(process.env.KEETA_NETWORK ?? 'test', account));
	}
	// A local network: the test network's ID, at other representatives.
	const representatives = JSON.parse(reps).map((rep) => ({
		key: KeetaNet.lib.Account.fromPublicKeyString(rep.key),
		endpoints: { api: rep.api, p2p: rep.p2p }
	}));
	return(new KeetaNet.UserClient({
		client: new KeetaNet.Client(representatives),
		signer: account,
		network: KeetaNet.Client.Config.NetworkIDs.test,
		networkAlias: 'test',
		usePublishAid: false
	}));
}

/** The sequencer that orders the jar's calls: `sequencer` names it, or any if unnamed (to deploy). */
async function sequencerFor(contracts, sequencer) {
	const url = process.env.KEETA_SEQUENCER_URL;
	if (url !== undefined && url !== '') {
		const metadata = await (await fetch(new URL('/serviceMetadata', url))).json();
		return(new Contracts.Provider(url, metadata, contracts));
	}
	const providers = await contracts.getProviders();
	const provider = providers.find((candidate) => sequencer === undefined || candidate.sequencer === sequencer);
	if (provider === undefined) {
		throw(new Error(sequencer === undefined ? 'the network lists no sequencer' : `the network lists no sequencer ${sequencer}`));
	}
	return(provider);
}

/** The jar's interface: from JAR_INTERFACE (a file, or a contract verifier), or ../interface.json. */
async function interfaceOf(jar) {
	const source = process.env.JAR_INTERFACE ?? new URL('../interface.json', import.meta.url);
	if (/^https?:/u.test(String(source))) {
		const record = await (await fetch(new URL(`api/verifications/${jar}`, source))).json();
		const verified = record.verification?.interface;
		if (verified === undefined || verified === null) {
			throw(new Error(`${source} has not verified ${jar}`));
		}
		return(verified);
	}
	return(JSON.parse(readFileSync(source, 'utf8')));
}

// ---------------------------------------------------------------------------
// The commands
// ---------------------------------------------------------------------------

function kta(amount) {
	const match = /^(\d+)(?:\.(\d{0,18}))?$/u.exec(amount);
	if (match === null) {
		throw(new Error(`not an amount of KTA: ${amount}`));
	}
	return(BigInt(match[1]) * 10n ** BigInt(DECIMALS) + BigInt((match[2] ?? '').padEnd(DECIMALS, '0')));
}

function formatKta(amount) {
	const whole = amount / 10n ** BigInt(DECIMALS);
	const fraction = (amount % 10n ** BigInt(DECIMALS)).toString().padStart(DECIMALS, '0').replace(/0+$/u, '');
	return(fraction === '' ? whole.toString() : `${whole}.${fraction}`);
}

const USAGE = readFileSync(new URL(import.meta.url), 'utf8').split('\n').slice(2, 12).map((line) => line.replace(/^ \* ?/u, '')).join('\n');

async function main(client, command, args) {
	const contracts = new Contracts.Client(client);

	if (command === 'deploy') {
		const [file] = args;
		if (file === undefined) {
			throw(new Error('usage: jar.mjs deploy <keeta_tip_jar.so>'));
		}
		const deployed = await contracts.deploy({ code: readFileSync(file), sequencer: await sequencerFor(contracts) });
		console.log(deployed.contract);
		return;
	}

	const jar = env('JAR');
	const contract = await interfaceOf(jar);
	const { encode, decode, stateId } = codec(contract);
	const instruction = (value, writable = true) => ({
		contract: jar,
		accounts: [{ owner: jar, id: stateId('jar'), writable }],
		data: encode(contract.instruction, value).toString('base64')
	});

	if (command === 'show') {
		const view = contract.views.find((candidate) => candidate.instruction === 'Show');
		const { returnData } = await contracts.simulate({ instruction: instruction('Show', false) });
		const shown = decode(view.returns, returnData);
		const baseToken = client.baseToken.publicKeyString.get();
		const holdings = shown.holdings.map(([token, amount]) => (token === baseToken ? `${formatKta(amount)} KTA` : `${amount} of ${token}`));
		console.log(`owner         ${shown.owner}`);
		console.log(`tips          ${shown.tips}`);
		console.log(`holding       ${holdings.join(', ') || 'nothing'}`);
		console.log(`last message  ${JSON.stringify(shown.last_message)}`);
		console.log(`last tipper   ${shown.last_tipper === 'None' ? '-' : shown.last_tipper.Some}`);
		return;
	}

	const calls = {
		open: () => ({ instruction: instruction('Open') }),
		tip: () => {
			const [amount, message = ''] = args;
			if (amount === undefined) {
				throw(new Error('usage: jar.mjs tip <KTA> <message>'));
			}
			return({ instruction: instruction({ Tip: { message } }), funds: [{ token: client.baseToken, amount: kta(amount) }] });
		},
		withdraw: () => ({ instruction: instruction('Withdraw') })
	};
	const record = await contracts.getContract(jar);
	if (record === null) {
		throw(new Error(`${jar} is not a contract`));
	}
	const sequencer = await sequencerFor(contracts, record.sequencer);
	const result = await sequencer.call(calls[command]());
	console.log(`ok: block ${result.block}, gas used ${result.gasUsed}`);
}

const [command, ...args] = process.argv.slice(2);
if (!['deploy', 'open', 'tip', 'show', 'withdraw'].includes(command)) {
	console.error(USAGE);
	process.exit(1);
}

let client;
try {
	client = userClient();
	await main(client, command, args);
} catch (error) {
	console.error(error instanceof Error ? error.message : error);
	process.exitCode = 1;
} finally {
	// The client keeps connections to the representatives open until destroyed.
	await client?.destroy();
}
