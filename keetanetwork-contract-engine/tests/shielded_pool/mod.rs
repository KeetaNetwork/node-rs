//! The shielded pool (SPEC i) and its verifier contract, with notes, the
//! commitment tree and proofs made the way a wallet makes them: the pool
//! never sees a key, only proofs from the real prover.

use keetanetwork_contract_std::sha256;
use keetanetwork_shielded_core::abi::state::{Config, TreeAccount};
use keetanetwork_shielded_core::abi::{
	self, binding_message, events, pool_id_preimage, SpendFields, CONFIG_ID, CT_LEN, DEPTH, OP_DEPOSIT, OP_INIT,
	OP_SET_DEPOSITS, OP_TRANSFER, OP_WITHDRAW, TREE_ID, VERIFIER_ACCOUNT_ID, ZERO, ZERO_ADDRESS,
};
use keetanetwork_shielded_core::encode::digest_to_bytes;
use keetanetwork_shielded_core::{note, poseidon2, Digest};
use keetanetwork_shielded_prover::{prove_spend, InputWitness, OutputWitness, SpendWitness};

use super::*;

const NETWORK: u64 = 0x5445_5354;
const SALT: [u8; 32] = [0x5a; 32];
const UNIT_EXP: u8 = 9;
const UNIT: u128 = 1_000_000_000;
/// What a wallet sets as a spend's gas limit (SPEC g).
const SPEND_GAS_LIMIT: u64 = 8_500_000;
const DEPOSIT_GAS_LIMIT: u64 = 200_000;
const EXPIRY_WINDOW_MS: i64 = 300_000;

/// SplitMix64: the tests' randomness, fixed by a seed.
struct Rng(u64);

impl Rng {
	fn next(&mut self) -> u64 {
		self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
		let mut z = self.0;
		z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
		z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
		z ^ (z >> 31)
	}

	fn below(&mut self, n: u64) -> u64 {
		self.next() % n
	}

	fn fill(&mut self, out: &mut [u8]) {
		for chunk in out.chunks_mut(8) {
			let word = self.next().to_le_bytes();
			chunk.copy_from_slice(&word[..chunk.len()]);
		}
	}

	fn bytes32(&mut self) -> [u8; 32] {
		let mut out = [0u8; 32];
		self.fill(&mut out);
		out
	}

	fn ciphertext(&mut self) -> [u8; CT_LEN] {
		let mut out = [0u8; CT_LEN];
		self.fill(&mut out);
		out
	}
}

/// A holder of notes: the keys only a wallet knows.
struct Keys {
	ask: Digest,
	nk: Digest,
	tag: Digest,
}

fn keys(holder: u32) -> Keys {
	let ask: Digest = core::array::from_fn(|i| 1_000 * holder + i as u32 + 1);
	let nk: Digest = core::array::from_fn(|i| 1_000 * holder + i as u32 + 501);
	Keys { tag: note::owner_tag(&ask, &nk), ask, nk }
}

#[derive(Clone, Debug)]
struct Note {
	holder: usize,
	value: u64,
	rseed: [u8; 32],
	position: u32,
}

/// The tree's layers, from the leaves up: what a wallet keeps (as a
/// frontier and witnesses), computed here from every leaf.
fn layers(leaves: &[Digest]) -> Vec<Vec<Digest>> {
	let mut layers = vec![leaves.to_vec()];
	for k in 0..DEPTH {
		let next = layers[k]
			.chunks(2)
			.map(|pair| poseidon2::compress(&pair[0], pair.get(1).unwrap_or(&ZERO[k])))
			.collect();
		layers.push(next);
	}
	layers
}

fn tree_root(leaves: &[Digest]) -> Digest {
	layers(leaves)[DEPTH]
		.first()
		.copied()
		.unwrap_or(ZERO[DEPTH])
}

fn tree_path(leaves: &[Digest], position: u32) -> [Digest; DEPTH] {
	let layers = layers(leaves);
	core::array::from_fn(|k| {
		layers[k]
			.get(((position >> k) ^ 1) as usize)
			.copied()
			.unwrap_or(ZERO[k])
	})
}

fn raw(account: &str) -> abi::Address {
	addr(account).0
}

fn pool_accounts(pool: &str, op: u8, nfs: Option<(&Digest, &Digest)>) -> Vec<AccountMeta> {
	abi::accounts(op, nfs.map(|nfs| nfs.0), nfs.map(|nfs| nfs.1))
		.expect("an op")
		.into_iter()
		.map(|(id, writable)| AccountMeta { owner: pool.to_string(), id, writable })
		.collect()
}

/// A spend a wallet has proven, ready to submit.
#[derive(Clone)]
struct Spend {
	fields: SpendFields,
	ct0: [u8; CT_LEN],
	ct1: [u8; CT_LEN],
	proof: Vec<u8>,
	inputs: Vec<Note>,
	outputs: [Note; 2],
}

impl Spend {
	fn data(&self) -> Vec<u8> {
		abi::spend_instruction(&self.fields, &self.ct0, &self.ct1, &self.proof)
	}

	fn accounts(&self, pool: &str, verifier: &str) -> Vec<AccountMeta> {
		let mut accounts = pool_accounts(pool, self.fields.op, Some((&self.fields.nf0, &self.fields.nf1)));
		accounts.push(AccountMeta::readonly(verifier, VERIFIER_ACCOUNT_ID));
		accounts
	}
}

/// A pool of the native token (units of 10^9) with its verifier, run by
/// alice; alice, bob and carol hold the token; carol relays.
struct Pool {
	world: World,
	pool: String,
	verifier: String,
	token: String,
	pool_id: [u8; 32],
	holders: Vec<Keys>,
	leaves: Vec<Digest>,
	notes: Vec<Note>,
	rng: Rng,
	/// Pool units: deposited, withdrawn and paid in fees.
	deposited: u128,
	withdrawn: u128,
	fees: u128,
}

impl Pool {
	fn new(seed: u64) -> (Self, LedgerOutcome) {
		let mut world = World::new();
		let verifier = world.deploy("keeta-stark-verifier");
		let pool = world.deploy("keeta-shielded-pool");
		let token = native_token();
		for who in [world.alice.clone(), world.bob.clone(), world.carol.clone()] {
			world.host.credit(&who, &token, 1_000_000_000 * UNIT);
		}
		let init = abi::Init {
			token: raw(&token),
			verifier: raw(&verifier),
			network_id: NETWORK,
			salt: SALT,
			unit_exp: UNIT_EXP,
		};
		let alice = world.alice.clone();
		let call = world.call(&alice).with_gas_limit(DEPOSIT_GAS_LIMIT);
		let outcome = world
			.execute(&call, &Instruction::new(&pool, pool_accounts(&pool, OP_INIT, None), init.to_bytes().to_vec()))
			.expect("init");
		let pool_id = sha256(&[&pool_id_preimage(NETWORK, &raw(&pool), &SALT)]);
		let this = Self {
			world,
			pool,
			verifier,
			token,
			pool_id,
			holders: (0..3).map(keys).collect(),
			leaves: Vec::new(),
			notes: Vec::new(),
			rng: Rng(seed),
			deposited: 0,
			withdrawn: 0,
			fees: 0,
		};
		(this, outcome)
	}

	fn state(&self, id: &[u8; 32]) -> Option<Vec<u8>> {
		self.world.host.storage_of(&self.pool).remove(id.as_slice())
	}

	fn config(&self) -> Config {
		Config::parse(&self.state(&CONFIG_ID).expect("config")).expect("a config")
	}

	fn pool_balance(&self) -> BigUint {
		self.world.balance(&self.pool, &self.token)
	}

	fn event<'o>(&self, outcome: &'o LedgerOutcome) -> Vec<(&'o str, &'o str)> {
		let events: Vec<_> = outcome
			.events
			.iter()
			.filter(|event| event.contract == self.pool)
			.collect();
		assert_eq!(events.len(), 1, "one pool event per call");
		events[0]
			.attributes
			.iter()
			.map(|(key, value)| (key.as_str(), value.as_str()))
			.collect()
	}

	fn deposit_call(&mut self, from: &str, funds: Vec<Fund>, data: Vec<u8>) -> Result<LedgerOutcome, EngineError> {
		let call = self
			.world
			.call(from)
			.with_funds(funds)
			.with_gas_limit(DEPOSIT_GAS_LIMIT);
		let accounts = pool_accounts(&self.pool, OP_DEPOSIT, None);
		self.world
			.execute(&call, &Instruction::new(&self.pool, accounts, data))
	}

	/// Alice deposits a note of `value` pool units for `holder`.
	fn deposit(&mut self, holder: usize, value: u64) -> LedgerOutcome {
		let rseed = self.rng.bytes32();
		let commitment = note::commit(value, &self.holders[holder].tag, &rseed);
		let ct = self.rng.ciphertext();
		let alice = self.world.alice.clone();
		let funds = vec![Fund::new(&self.token, u128::from(value) * UNIT)];
		let outcome = self
			.deposit_call(&alice, funds, abi::deposit_instruction(&commitment.inner, &ct))
			.expect("deposit");
		let position = self.leaves.len() as u32;
		self.leaves.push(commitment.cm);
		self.notes.push(Note { holder, value, rseed, position });
		self.deposited += u128::from(value);
		let expected = events::deposit(u64::from(position), &commitment.cm, &ct, value, &tree_root(&self.leaves));
		assert_eq!(self.event(&outcome), as_pairs(&expected));
		outcome
	}

	/// Prove spending `inputs` (one or two of the unspent notes, by index;
	/// one is padded with a zero-value dummy) into `outputs` (holder,
	/// value), against the current root.
	#[allow(clippy::too_many_arguments)]
	fn prove(
		&mut self,
		inputs: &[usize],
		outputs: [(usize, u64); 2],
		op: u8,
		amount: u64,
		fee: u64,
		recipient: abi::Address,
		relayer: abi::Address,
	) -> Spend {
		let notes: Vec<Note> = inputs.iter().map(|&i| self.notes[i].clone()).collect();
		let witness_of = |pool: &mut Self, note: Option<&Note>| match note {
			Some(note) => {
				let keys = &pool.holders[note.holder];
				InputWitness {
					value: note.value,
					ask: keys.ask,
					nk: keys.nk,
					rseed: note.rseed,
					position: note.position,
					path: tree_path(&pool.leaves, note.position),
				}
			}
			None => {
				let keys = &pool.holders[notes[0].holder];
				InputWitness {
					value: 0,
					ask: keys.ask,
					nk: keys.nk,
					rseed: pool.rng.bytes32(),
					position: 0,
					path: [[0; 8]; DEPTH],
				}
			}
		};
		let input_witnesses = [witness_of(self, notes.first()), witness_of(self, notes.get(1))];
		let output_notes =
			outputs.map(|(holder, value)| Note { holder, value, rseed: self.rng.bytes32(), position: 0 });
		let output_witnesses = output_notes.clone().map(|note| OutputWitness {
			value: note.value,
			owner_tag: self.holders[note.holder].tag,
			rseed: note.rseed,
		});
		let (ct0, ct1) = (self.rng.ciphertext(), self.rng.ciphertext());
		let expiry_ms = self.world.time_millis + EXPIRY_WINDOW_MS;
		let message =
			binding_message(op, &self.pool_id, &recipient, &relayer, expiry_ms, &sha256(&[&ct0]), &sha256(&[&ct1]));
		let root = tree_root(&self.leaves);
		let witness = SpendWitness {
			inputs: input_witnesses,
			outputs: output_witnesses,
			amount,
			fee,
			d: sha256(&[&message]),
			root,
		};
		let (proof, pv) = prove_spend(&witness, self.rng.bytes32(), self.rng.bytes32()).expect("prove");
		let digest = |at: usize| -> Digest { pv[at..at + 8].try_into().expect("8 elements") };
		let fields = SpendFields {
			op,
			root,
			nf0: digest(8),
			nf1: digest(16),
			cm0: digest(24),
			cm1: digest(32),
			amount,
			fee,
			recipient,
			relayer,
			expiry_ms,
		};
		assert_eq!(fields.public_values(&witness.d), pv);
		Spend { fields, ct0, ct1, proof, inputs: notes, outputs: output_notes }
	}

	fn submit_as(&mut self, caller: &str, spend: &Spend, data: Vec<u8>) -> Result<LedgerOutcome, EngineError> {
		let call = self.world.call(caller).with_gas_limit(SPEND_GAS_LIMIT);
		self.world
			.execute(&call, &Instruction::new(&self.pool, spend.accounts(&self.pool, &self.verifier), data))
	}

	/// Submit as the relayer (or alice, with no relayer), and on success
	/// apply the spend to the wallet's view and check the call's event.
	fn submit(&mut self, spend: &Spend) -> Result<LedgerOutcome, EngineError> {
		let caller = if spend.fields.relayer == ZERO_ADDRESS {
			self.world.alice.clone()
		} else {
			self.world.carol.clone()
		};
		let outcome = self.submit_as(&caller, spend, spend.data())?;
		let leaf = self.leaves.len() as u32;
		self.leaves.extend([spend.fields.cm0, spend.fields.cm1]);
		self.notes.retain(|note| {
			!spend
				.inputs
				.iter()
				.any(|spent| spent.position == note.position)
		});
		for (k, output) in spend.outputs.iter().enumerate() {
			if output.value > 0 {
				self.notes
					.push(Note { position: leaf + k as u32, ..output.clone() });
			}
		}
		self.withdrawn += u128::from(spend.fields.amount);
		self.fees += u128::from(spend.fields.fee);
		let expected = events::spend(&spend.fields, u64::from(leaf), &spend.ct0, &spend.ct1, &tree_root(&self.leaves));
		assert_eq!(self.event(&outcome), as_pairs(&expected));
		for nf in [&spend.fields.nf0, &spend.fields.nf1] {
			assert_eq!(self.state(&digest_to_bytes(nf)), Some(vec![1]));
		}
		Ok(outcome)
	}

	/// The book: the pool holds what was deposited less what was withdrawn
	/// and paid in fees, which is also the value of the unspent notes; and
	/// the tree account agrees with the wallet's tree.
	fn check_book(&self) {
		let book = self.deposited - self.withdrawn - self.fees;
		assert_eq!(self.pool_balance(), big(book * UNIT));
		let unspent: u128 = self.notes.iter().map(|note| u128::from(note.value)).sum();
		assert_eq!(unspent, book);
		let tree = self.state(&TREE_ID).expect("tree");
		let tree = TreeAccount(&tree);
		assert_eq!(tree.next_index(), self.leaves.len() as u64);
		assert_eq!(tree.latest_root(), Some(digest_to_bytes(&tree_root(&self.leaves)).as_slice()));
	}
}

type ChangeAccounts<'a> = dyn Fn(&mut Vec<AccountMeta>) + 'a;

fn as_pairs(attributes: &events::Attributes) -> Vec<(&str, &str)> {
	attributes
		.iter()
		.map(|(key, value)| (*key, value.as_str()))
		.collect()
}

#[test]
fn shielded_pool_deposits_transfers_and_withdraws() {
	let (mut pool, init) = Pool::new(1);
	let (alice, carol) = (pool.world.alice.clone(), pool.world.carol.clone());
	let expected =
		events::init(&raw(&pool.token), &raw(&pool.verifier), NETWORK, &SALT, UNIT_EXP, &pool.pool_id, &ZERO[DEPTH]);
	assert_eq!(pool.event(&init), as_pairs(&expected));
	let config = pool.config();
	assert_eq!(
		config,
		Config {
			version: 1,
			flags: 1,
			unit_exp: UNIT_EXP,
			network_id: NETWORK,
			token: raw(&pool.token),
			verifier: raw(&pool.verifier),
			admin: raw(&alice),
			salt: SALT,
			pool_id: pool.pool_id,
		}
	);
	pool.check_book();

	let first = pool.deposit(0, 500);
	let second = pool.deposit(0, 300);
	pool.check_book();

	// Alice sends 700 to bob, keeping 90, and carol relays it for 10.
	let transfer = pool.prove(&[0, 1], [(1, 700), (0, 90)], OP_TRANSFER, 0, 10, ZERO_ADDRESS, raw(&carol));
	let carol_before = pool.world.balance(&carol, &pool.token);
	let sent = pool.submit(&transfer).expect("transfer");
	assert_eq!(pool.world.balance(&carol, &pool.token), carol_before + big(10 * UNIT));
	assert_eq!(
		sent.effects,
		vec![Effect::Send {
			from: pool.pool.clone(),
			to: carol.clone(),
			token: pool.token.clone(),
			amount: big(10 * UNIT),
			external: Some("KEETA POOL".into()),
		}]
	);
	pool.check_book();

	// Bob withdraws 650 of his 700 to dave, keeping 45, for a fee of 5.
	let dave = account(4);
	let bobs = pool
		.notes
		.iter()
		.position(|note| note.holder == 1)
		.expect("bob's note");
	let withdraw = pool.prove(&[bobs], [(1, 45), (1, 0)], OP_WITHDRAW, 650, 5, raw(&dave), raw(&carol));
	let withdrawn = pool.submit(&withdraw).expect("withdraw");
	assert_eq!(pool.world.balance(&dave, &pool.token), big(650 * UNIT));
	pool.check_book();

	// Alice withdraws her change herself, with no relayer and no fee.
	let alices = pool
		.notes
		.iter()
		.position(|note| note.holder == 0)
		.expect("alice's change");
	let direct = pool.prove(&[alices], [(0, 0), (0, 0)], OP_WITHDRAW, 90, 0, raw(&alice), ZERO_ADDRESS);
	let direct_outcome = pool.submit(&direct).expect("withdraw without a relayer");
	pool.check_book();
	assert_eq!(pool.pool_balance(), big(45 * UNIT));

	let pool_elf = elf("keeta-shielded-pool").len();
	let verifier_elf = elf("keeta-stark-verifier").len();
	println!("shielded pool: pool ELF {pool_elf} bytes, verifier ELF {verifier_elf} bytes (limit 524288)");
	println!("shielded pool: init gas {}, call data {} bytes", init.gas_used, abi::INIT_LEN);
	for (name, outcome) in [("deposit 500", &first), ("deposit 300", &second)] {
		println!("shielded pool: {name} gas {}, call data {} bytes", outcome.gas_used, abi::DEPOSIT_LEN);
		assert!(outcome.gas_used < 80_000, "{name}: {} gas", outcome.gas_used);
	}
	for (name, spend, outcome) in [
		("transfer", &transfer, &sent),
		("withdraw", &withdraw, &withdrawn),
		("withdraw (no relayer)", &direct, &direct_outcome),
	] {
		let data = spend.data().len();
		println!(
			"shielded pool: {name} gas {}, call data {data} bytes, proof {} bytes",
			outcome.gas_used,
			spend.proof.len()
		);
		assert!(outcome.gas_used <= 7_500_000, "{name}: {} gas", outcome.gas_used);
		assert!(data <= 65_536, "{name}: {data} bytes");
	}
}

#[test]
fn shielded_pool_refuses_a_double_spend() {
	let (mut pool, _) = Pool::new(2);
	pool.deposit(0, 40);
	pool.deposit(0, 60);
	pool.deposit(0, 25);
	let spend = pool.prove(&[0, 1], [(1, 100), (0, 0)], OP_TRANSFER, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS);
	pool.submit(&spend).expect("first spend");
	let alice = pool.world.alice.clone();

	// The same call again, and a new proof spending one of the same notes.
	let again = pool.submit_as(&alice, &spend, spend.data());
	assert_eq!(contract_error(again), "pool: double spend");
	let spent = spend.inputs[1].clone();
	pool.notes.push(spent);
	let reuse = pool.prove(&[0, 2], [(1, 85), (0, 0)], OP_TRANSFER, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS);
	assert_eq!(reuse.fields.nf1, spend.fields.nf1);
	let reused = pool.submit_as(&alice, &reuse, reuse.data());
	assert_eq!(contract_error(reused), "pool: double spend");

	// One nullifier twice in one call: the engine refuses the account list
	// before the pool runs.
	let mut twice = reuse.clone();
	twice.fields.nf1 = twice.fields.nf0;
	let result = pool.submit_as(&alice, &twice, twice.data());
	assert!(
		matches!(&result, Err(EngineError::InvalidInstruction { reason }) if reason.contains("listed twice")),
		"{result:?}"
	);
	pool.notes.pop();
	pool.check_book();
}

#[test]
fn shielded_pool_refuses_roots_outside_the_ring() {
	let (mut pool, _) = Pool::new(3);
	for value in [10, 20, 30, 40] {
		pool.deposit(0, value);
	}
	let early = pool.prove(&[0, 1], [(1, 30), (0, 0)], OP_TRANSFER, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS);
	let late = pool.prove(&[2, 3], [(1, 70), (0, 0)], OP_TRANSFER, 0, 0, ZERO_ADDRESS, ZERO_ADDRESS);

	// 127 more roots: the anchor is the oldest of the ring's 128, still good.
	for _ in 0..127 {
		pool.deposit(2, 1);
	}
	pool.submit(&early).expect("the oldest root in the ring");
	pool.check_book();

	// The spend pushed one more root: the anchor is gone.
	let alice = pool.world.alice.clone();
	let result = pool.submit_as(&alice, &late, late.data());
	assert_eq!(contract_error(result), "pool: unknown root");

	// Roots that were never the tree's.
	for root in [[0u32; 8], [7u32; 8]] {
		let mut other = late.clone();
		other.fields.root = root;
		let result = pool.submit_as(&alice, &other, other.data());
		assert_eq!(contract_error(result), "pool: unknown root");
	}
	pool.check_book();
}

#[test]
fn shielded_pool_refuses_changed_recipient_relayer_fee_and_bindings() {
	let (mut pool, _) = Pool::new(4);
	let (alice, bob, carol) = (pool.world.alice.clone(), pool.world.bob.clone(), pool.world.carol.clone());
	let (dave, erin) = (account(4), account(5));
	pool.deposit(1, 400);
	pool.deposit(1, 600);
	let spend = pool.prove(&[0, 1], [(1, 200), (0, 100)], OP_WITHDRAW, 693, 7, raw(&dave), raw(&carol));
	let before = pool.world.host.storage_of(&pool.pool);
	let refused = |pool: &mut Pool, caller: &str, change: &dyn Fn(&mut Spend)| {
		let mut changed = spend.clone();
		change(&mut changed);
		let data = changed.data();
		contract_error(pool.submit_as(caller, &changed, data))
	};

	// What the proof binds, changed: the verifier refuses it.
	let rejected = "verifier: proof rejected";
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.recipient = raw(&erin)), rejected);
	assert_eq!(refused(&mut pool, &dave, &|s| s.fields.relayer = raw(&dave)), rejected);
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.fee += 1), rejected);
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.fee -= 1), rejected);
	assert_eq!(
		refused(&mut pool, &carol, &|s| {
			s.fields.fee += 1;
			s.fields.amount -= 1;
		}),
		rejected
	);
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.amount += 1), rejected);
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.expiry_ms += 1), rejected);
	assert_eq!(refused(&mut pool, &carol, &|s| s.ct0[100] ^= 1), rejected);
	assert_eq!(refused(&mut pool, &carol, &|s| s.ct1[1_400] ^= 1), rejected);
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.cm1[3] ^= 1), rejected);
	assert_eq!(refused(&mut pool, &carol, &|s| s.proof[1_000] ^= 1), rejected);

	// Checked before the proof.
	assert_eq!(refused(&mut pool, &bob, &|_| {}), "pool: caller is not the relayer");
	assert_eq!(refused(&mut pool, &alice, &|s| s.fields.relayer = ZERO_ADDRESS), "pool: fee needs a relayer");
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.op = OP_TRANSFER), "pool: bad operation fields");
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.recipient = ZERO_ADDRESS), "pool: bad operation fields");
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.amount = 1 << 40), "pool: pool balance too low");
	assert_eq!(refused(&mut pool, &carol, &|s| s.fields.nf0[0] = 0x7f00_0001), "pool: non-canonical element");
	let short = spend.data()[..abi::SPEND_HEADER_LEN].to_vec();
	assert_eq!(contract_error(pool.submit_as(&carol, &spend, short)), "pool: bad instruction");
	let funded = pool
		.world
		.call(&carol)
		.with_funds([Fund::new(&pool.token, UNIT)])
		.with_gas_limit(SPEND_GAS_LIMIT);
	let instruction = Instruction::new(&pool.pool, spend.accounts(&pool.pool, &pool.verifier), spend.data());
	assert_eq!(contract_error(pool.world.execute(&funded, &instruction)), "pool: bad funds");
	// The nullifiers' accounts swapped; the verifier's missing, writable, or another contract's.
	let other = pool.world.deploy("keeta-stark-verifier");
	let lists: [&ChangeAccounts<'_>; 4] = [
		&|accounts| accounts.swap(2, 3),
		&|accounts| {
			accounts.pop();
		},
		&|accounts| accounts[4].writable = true,
		&|accounts| accounts[4].owner = other.clone(),
	];
	for change in lists {
		let mut accounts = spend.accounts(&pool.pool, &pool.verifier);
		change(&mut accounts);
		let call = pool.world.call(&carol).with_gas_limit(SPEND_GAS_LIMIT);
		let listed = Instruction::new(&pool.pool, accounts, spend.data());
		let result = pool.world.execute(&call, &listed);
		assert!(
			matches!(&result, Err(EngineError::Contract { message }) if message == "pool: wrong accounts")
				|| matches!(&result, Err(EngineError::InvalidInstruction { .. })),
			"{result:?}"
		);
	}

	// Too late.
	let now = pool.world.time_millis;
	pool.world.time_millis = spend.fields.expiry_ms;
	assert_eq!(contract_error(pool.submit_as(&carol, &spend, spend.data())), "pool: expired");
	pool.world.time_millis = now;

	// None of it wrote anything; the call as proven still goes through.
	assert_eq!(pool.world.host.storage_of(&pool.pool), before);
	pool.submit(&spend).expect("the spend as proven");
	assert_eq!(pool.world.balance(&dave, &pool.token), big(693 * UNIT));
	pool.check_book();
}

#[test]
fn shielded_pool_book_equals_deposits_less_withdrawals_and_fees() {
	let (mut pool, _) = Pool::new(5);
	let carol = pool.world.carol.clone();
	let mut spends = 0;
	for _ in 0..30 {
		let roll = pool.rng.below(10);
		if pool.notes.is_empty() || roll < 4 || spends >= 10 {
			let holder = pool.rng.below(3) as usize;
			let value = 1 + pool.rng.below(1_000);
			pool.deposit(holder, value);
		} else {
			// One holder's notes, one or two of them.
			let pick = pool.rng.below(pool.notes.len() as u64) as usize;
			let holder = pool.notes[pick].holder;
			let theirs: Vec<usize> = (0..pool.notes.len())
				.filter(|&i| pool.notes[i].holder == holder)
				.collect();
			let count = if theirs.len() >= 2 && pool.rng.below(2) == 0 {
				2
			} else {
				1
			};
			let inputs = &theirs[..count];
			let total: u64 = inputs.iter().map(|&i| pool.notes[i].value).sum();
			let relayed = pool.rng.below(2) == 0;
			let fee = if relayed {
				pool.rng.below(total.min(5) + 1)
			} else {
				0
			};
			let relayer = if relayed {
				raw(&carol)
			} else {
				ZERO_ADDRESS
			};
			let withdraw = pool.rng.below(2) == 0 && total > fee;
			let amount = if withdraw {
				1 + pool.rng.below(total - fee)
			} else {
				0
			};
			let rest = total - fee - amount;
			let to = pool.rng.below(3) as usize;
			let first = pool.rng.below(rest + 1);
			let (op, recipient) = if withdraw {
				(OP_WITHDRAW, raw(&account(10 + to as u8)))
			} else {
				(OP_TRANSFER, ZERO_ADDRESS)
			};
			let inputs = inputs.to_vec();
			let spend = pool.prove(&inputs, [(to, first), (holder, rest - first)], op, amount, fee, recipient, relayer);
			pool.submit(&spend).expect("spend");
			spends += 1;
			// A replay changes nothing.
			let alice = pool.world.alice.clone();
			let replay = pool.submit_as(&alice, &spend, spend.data());
			assert!(replay.is_err());
		}
		pool.check_book();
	}
	assert!(spends >= 5, "{spends} spends");
	println!(
		"shielded pool: {spends} spends; deposited {}, withdrawn {}, fees {}, book {}",
		pool.deposited,
		pool.withdrawn,
		pool.fees,
		pool.deposited - pool.withdrawn - pool.fees
	);
}

#[test]
fn shielded_pool_init_admin_and_deposit_rules() {
	let (mut pool, _) = Pool::new(6);
	let (alice, bob) = (pool.world.alice.clone(), pool.world.bob.clone());
	let instruction =
		|pool: &Pool, op: u8, data: Vec<u8>| Instruction::new(&pool.pool, pool_accounts(&pool.pool, op, None), data);
	let run = |pool: &mut Pool, caller: &str, instruction: Instruction| {
		let call = pool.world.call(caller);
		pool.world.execute(&call, &instruction)
	};

	// Init once.
	let init = abi::Init {
		token: raw(&pool.token),
		verifier: raw(&pool.verifier),
		network_id: NETWORK,
		salt: SALT,
		unit_exp: 9,
	};
	let again = instruction(&pool, OP_INIT, init.to_bytes().to_vec());
	assert_eq!(contract_error(run(&mut pool, &bob, again)), "pool: already initialized");

	// Only the admin closes and opens deposits.
	let close = instruction(&pool, OP_SET_DEPOSITS, abi::set_deposits_instruction(false).to_vec());
	assert_eq!(contract_error(run(&mut pool, &bob, close.clone())), "pool: not admin");
	let closed = run(&mut pool, &alice, close).expect("close");
	assert_eq!(pool.event(&closed), as_pairs(&events::deposits(false)));
	assert!(!pool.config().deposits_open());
	let rseed = pool.rng.bytes32();
	let inner = note::commit(5, &pool.holders[0].tag, &rseed).inner;
	let ct = pool.rng.ciphertext();
	let deposit = abi::deposit_instruction(&inner, &ct);
	let funds = || vec![Fund::new(native_token(), 5 * UNIT)];
	assert_eq!(contract_error(pool.deposit_call(&alice, funds(), deposit.clone())), "pool: deposits closed");
	let open = instruction(&pool, OP_SET_DEPOSITS, abi::set_deposits_instruction(true).to_vec());
	run(&mut pool, &alice, open).expect("open");
	assert!(pool.config().deposits_open());

	// Deposits: one fund, in the pool's token, whole units, within a u64.
	let wusd = generate_identifier_ref(91, KeyPairType::TOKEN, 0).to_string();
	pool.world.host.credit(&alice, &wusd, 1_000 * UNIT);
	pool.world
		.host
		.credit(&alice, &pool.token, u128::from(u64::MAX) * UNIT * 2);
	let token = pool.token.clone();
	let cases: Vec<(Vec<Fund>, &str)> = vec![
		(vec![], "pool: bad funds"),
		(vec![Fund::new(&wusd, 5 * UNIT)], "pool: bad funds"),
		(vec![Fund::new(&token, 5 * UNIT), Fund::new(&wusd, 5 * UNIT)], "pool: bad funds"),
		(vec![Fund::new(&token, 5 * UNIT + 1)], "pool: not whole units"),
		(vec![Fund::new(&token, (u128::from(u64::MAX) + 1) * UNIT)], "pool: amount out of range"),
	];
	for (funds, message) in cases {
		assert_eq!(contract_error(pool.deposit_call(&alice, funds, deposit.clone())), message);
	}
	let mut non_canonical = deposit.clone();
	non_canonical[1..5].copy_from_slice(&0x7f00_0001u32.to_le_bytes());
	assert_eq!(contract_error(pool.deposit_call(&alice, funds(), non_canonical)), "pool: non-canonical element");
	assert_eq!(
		contract_error(pool.deposit_call(&alice, funds(), deposit[..deposit.len() - 1].to_vec())),
		"pool: bad instruction"
	);
	let writable_config = Instruction::new(
		&pool.pool,
		vec![AccountMeta::writable(&pool.pool, CONFIG_ID), AccountMeta::writable(&pool.pool, TREE_ID)],
		deposit.clone(),
	);
	let call = pool.world.call(&alice).with_funds(funds());
	assert_eq!(contract_error(pool.world.execute(&call, &writable_config)), "pool: wrong accounts");
	for (data, message) in [(vec![0x09], "pool: unknown operation"), (vec![], "pool: bad instruction")] {
		let unknown = instruction(&pool, OP_DEPOSIT, data);
		assert_eq!(contract_error(run(&mut pool, &alice, unknown)), message);
	}
	pool.check_book();

	// A pool not initialized yet, and an Init it refuses.
	let fresh = pool.world.deploy("keeta-shielded-pool");
	let call = pool.world.call(&alice).with_funds(funds());
	let early = Instruction::new(&fresh, pool_accounts(&fresh, OP_DEPOSIT, None), deposit);
	assert_eq!(contract_error(pool.world.execute(&call, &early)), "pool: not initialized");
	let zero_token = abi::Init { token: ZERO_ADDRESS, ..init };
	let refused = Instruction::new(&fresh, pool_accounts(&fresh, OP_INIT, None), zero_token.to_bytes().to_vec());
	assert_eq!(contract_error(run(&mut pool, &alice, refused)), "pool: bad instruction");
}

#[test]
fn shielded_pool_contracts_fit_and_never_call_keeta_verify() {
	let verify = solana_sbpf::ebpf::hash_symbol_name(b"keeta_verify").to_le_bytes();
	for (name, target) in [("keeta-shielded-pool", 200_000), ("keeta-stark-verifier", 507_904)] {
		let code = elf(name);
		assert!(code.len() <= target, "{name}: {} bytes", code.len());
		let calls = code
			.chunks_exact(8)
			.filter(|instruction| instruction[0] == 0x85 && instruction[4..] == verify)
			.count();
		assert_eq!(calls, 0, "{name} calls keeta_verify");
		println!("shielded pool: {name} ELF {} bytes", code.len());
	}
}

mod differential;
