//! The shielded pool, ABI v1 (SPEC i): notes of one token in a depth-32
//! Poseidon2 commitment tree, deposited in the clear and spent with
//! `keeta-spend-v1` proofs that the verifier contract checks.
//!
//! Accounts (owned by the pool): the config, the tree (frontier and a ring of
//! the last 128 roots) and one account per spent nullifier, whose id is the
//! nullifier. A spend also lists the verifier's account (read-only, empty),
//! so the sequencer stages the verifier's chain with the pool's. The pool's
//! balance of its token is the book. Spends carry no
//! signature: the proof shows knowledge of the notes' keys, and binds the
//! operation, pool, recipient, relayer, expiry and ciphertexts through D.

use keetanetwork_contract_std::zk::{poseidon2_hash, poseidon2_merkle};
use keetanetwork_contract_std::{
	attribute, bail, balance, entrypoint, invoke, send, sha256, Address, Context, ContractResult,
};
use keetanetwork_shielded_core::abi::state::{
	Config, TreeAccount, TreeAccountMut, CONFIG_LEN, FLAG_DEPOSITS_OPEN, TREE_LEN,
};
use keetanetwork_shielded_core::abi::{
	binding_message, pool_id_preimage, public_values, pv_to_bytes, spend_offset as o, CONFIG_ID, CT_LEN, DEPOSIT_LEN,
	DEPTH, INIT_LEN, MAX_UNIT_EXP, OP_DEPOSIT, OP_INIT, OP_SET_DEPOSITS, OP_TRANSFER, OP_WITHDRAW, PV_BYTES,
	SET_DEPOSITS_LEN, SPEND_HEADER_LEN, TREE_ID, VERIFIER_ACCOUNT_ID, VERSION, ZERO, ZERO_ADDRESS,
};
use keetanetwork_shielded_core::encode::{digest_from_slice, digest_to_bytes, limbs_u64};
use keetanetwork_shielded_core::text::{base64, hex};
use keetanetwork_shielded_core::{domain, Digest};

entrypoint!(process);

const MEMO: &str = "KEETA POOL";
const MAX_LEAVES: u64 = 1 << DEPTH;

fn process(ctx: &mut Context) -> ContractResult {
	match ctx.data.first() {
		None => bail!("pool: bad instruction"),
		Some(&OP_INIT) => init(ctx),
		Some(&OP_DEPOSIT) => deposit(ctx),
		Some(&OP_TRANSFER | &OP_WITHDRAW) => spend(ctx),
		Some(&OP_SET_DEPOSITS) => set_deposits(ctx),
		Some(_) => bail!("pool: unknown operation"),
	}
}

/// The instruction lists exactly these of the pool's accounts, `(id, writable)`, first.
fn check_accounts(ctx: &Context, expected: &[([u8; 32], bool)], total: usize) -> ContractResult {
	if ctx.accounts.len() != total {
		bail!("pool: wrong accounts");
	}
	for (account, (id, writable)) in ctx.accounts.iter().zip(expected) {
		if account.owner() != ctx.contract || account.id() != *id || account.is_writable() != *writable {
			bail!("pool: wrong accounts");
		}
	}
	Ok(())
}

fn config(ctx: &Context) -> ContractResult<Config> {
	let account = &ctx.accounts[0];
	match Config::parse(account.data()) {
		Some(config) if config.version == VERSION => Ok(config),
		_ => bail!("pool: not initialized"),
	}
}

fn tree<'c>(ctx: &'c mut Context) -> ContractResult<&'c mut [u8]> {
	let data = ctx.account(1)?.data_mut()?;
	if data.len() != TREE_LEN {
		bail!("pool: not initialized");
	}
	Ok(data)
}

fn bytes32(b: &[u8]) -> [u8; 32] {
	let mut out = [0u8; 32];
	out.copy_from_slice(b);
	out
}

fn address(b: &[u8]) -> Address {
	let mut out = [0u8; 34];
	out.copy_from_slice(b);
	Address(out)
}

fn u64_at(b: &[u8], at: usize) -> u64 {
	let mut out = [0u8; 8];
	out.copy_from_slice(&b[at..at + 8]);
	u64::from_le_bytes(out)
}

/// 10^unit_exp: base units per pool unit.
fn unit(config: &Config) -> u128 {
	10u128.pow(u32::from(config.unit_exp))
}

/// Appends `leaves` to the tree (one `keeta_poseidon2_merkle` call each) and
/// pushes one root. Returns the first leaf's index and the new root.
fn append(tree: &mut [u8], leaves: &[Digest]) -> ContractResult<(u64, Digest)> {
	let first = TreeAccount(tree).next_index();
	if first + leaves.len() as u64 > MAX_LEAVES {
		bail!("pool: tree full");
	}
	let Some(mut frontier) = TreeAccount(tree).frontier() else {
		bail!("pool: not initialized");
	};
	// On the heap: sBPF stack frames hold 4 KiB.
	let mut path = vec![0u32; 8 * (DEPTH + 1)];
	let mut nodes = vec![0u32; 8 * (DEPTH + 1)];
	let mut root = ZERO[DEPTH];
	for (k, leaf) in leaves.iter().enumerate() {
		let index = (first + k as u64) as u32;
		path[..8].copy_from_slice(leaf);
		for level in 0..DEPTH {
			let sibling = if (index >> level) & 1 == 1 {
				&frontier[level]
			} else {
				&ZERO[level]
			};
			path[8 * (level + 1)..8 * (level + 2)].copy_from_slice(sibling);
		}
		poseidon2_merkle(&path, u64::from(index), &mut nodes);
		for level in 0..DEPTH {
			if (index >> level) & 1 == 0 {
				frontier[level].copy_from_slice(&nodes[8 * level..8 * (level + 1)]);
			}
		}
		root.copy_from_slice(&nodes[8 * DEPTH..]);
	}
	let mut account = TreeAccountMut(tree);
	account.set_frontier(&frontier);
	account.set_next_index(first + leaves.len() as u64);
	account.push_root(&root);
	Ok((first, root))
}

fn init(ctx: &mut Context) -> ContractResult {
	let data = ctx.data;
	if data.len() != INIT_LEN {
		bail!("pool: bad instruction");
	}
	check_accounts(ctx, &[(CONFIG_ID, true), (TREE_ID, true)], 2)?;
	if !ctx.funds.is_empty() {
		bail!("pool: bad funds");
	}
	if !ctx.accounts[0].is_empty() || !ctx.accounts[1].is_empty() {
		bail!("pool: already initialized");
	}
	let token = address(&data[1..35]);
	let verifier = address(&data[35..69]);
	let network_id = u64_at(data, 69);
	let salt = bytes32(&data[77..109]);
	let unit_exp = data[109];
	if token.0 == ZERO_ADDRESS || unit_exp > MAX_UNIT_EXP {
		bail!("pool: bad instruction");
	}
	let pool_id = sha256(&[&pool_id_preimage(network_id, &ctx.contract.0, &salt)]);
	let config = Config {
		version: VERSION,
		flags: FLAG_DEPOSITS_OPEN,
		unit_exp,
		network_id,
		token: token.0,
		verifier: verifier.0,
		admin: ctx.caller.0,
		salt,
		pool_id,
	};
	ctx.account(0)?.set(&config.to_bytes())?;
	let tree = ctx.account(1)?;
	tree.resize(TREE_LEN)?;
	TreeAccountMut(tree.data_mut()?).init();
	attribute("event", "init");
	attribute("version", VERSION);
	attribute("token", hex(&token.0));
	attribute("verifier", hex(&verifier.0));
	attribute("network", network_id);
	attribute("salt", hex(&salt));
	attribute("unit_exp", unit_exp);
	attribute("pool_id", hex(&pool_id));
	attribute("root", hex(&digest_to_bytes(&ZERO[DEPTH])));
	Ok(())
}

fn deposit(ctx: &mut Context) -> ContractResult {
	let data = ctx.data;
	if data.len() != DEPOSIT_LEN {
		bail!("pool: bad instruction");
	}
	check_accounts(ctx, &[(CONFIG_ID, false), (TREE_ID, true)], 2)?;
	let config = config(ctx)?;
	if !config.deposits_open() {
		bail!("pool: deposits closed");
	}
	let Some(inner) = digest_from_slice(&data[1..33]) else {
		bail!("pool: non-canonical element");
	};
	let ct = &data[33..33 + CT_LEN];
	if ctx.funds.len() != 1 || ctx.funds[0].token.0 != config.token {
		bail!("pool: bad funds");
	}
	let amount = ctx.funds[0].amount;
	let unit = unit(&config);
	if !amount.is_multiple_of(unit) {
		bail!("pool: not whole units");
	}
	let units = amount / unit;
	if units == 0 || units > u128::from(u64::MAX) {
		bail!("pool: amount out of range");
	}
	let units = units as u64;
	let mut input = [0u32; 12];
	input[..4].copy_from_slice(&limbs_u64(units));
	input[4..].copy_from_slice(&inner);
	let cm = poseidon2_hash(domain::CM, &input);
	let (leaf, root) = append(tree(ctx)?, &[cm])?;
	attribute("event", "deposit");
	attribute("leaf", leaf);
	attribute("cm", hex(&digest_to_bytes(&cm)));
	attribute("ct", base64(ct));
	attribute("amount", units);
	attribute("root", hex(&digest_to_bytes(&root)));
	Ok(())
}

fn spend(ctx: &mut Context) -> ContractResult {
	let data = ctx.data;
	if data.len() <= SPEND_HEADER_LEN {
		bail!("pool: bad instruction");
	}
	let op = data[0];
	let nf_ids = [bytes32(&data[o::NF0..o::NF0 + 32]), bytes32(&data[o::NF1..o::NF1 + 32])];
	check_accounts(ctx, &[(CONFIG_ID, false), (TREE_ID, true)], 5)?;
	let config = config(ctx)?;
	if !ctx.funds.is_empty() {
		bail!("pool: bad funds");
	}
	let amount = u64_at(data, o::AMOUNT);
	let fee = u64_at(data, o::FEE);
	let recipient = address(&data[o::RECIPIENT..o::RECIPIENT + 34]);
	let relayer = address(&data[o::RELAYER..o::RELAYER + 34]);
	let expiry_ms = u64_at(data, o::EXPIRY) as i64;
	let fields_ok = match op {
		OP_TRANSFER => amount == 0 && recipient.0 == ZERO_ADDRESS,
		_ => amount > 0 && recipient.0 != ZERO_ADDRESS,
	};
	if !fields_ok {
		bail!("pool: bad operation fields");
	}
	if fee > 0 && relayer.0 == ZERO_ADDRESS {
		bail!("pool: fee needs a relayer");
	}
	if relayer.0 != ZERO_ADDRESS && ctx.caller != relayer {
		bail!("pool: caller is not the relayer");
	}
	if ctx.time_millis > expiry_ms {
		bail!("pool: expired");
	}
	let digest = |at: usize| digest_from_slice(&data[at..at + 32]);
	let (Some(root), Some(nf0), Some(nf1), Some(cm0), Some(cm1)) =
		(digest(o::ROOT), digest(o::NF0), digest(o::NF1), digest(o::CM0), digest(o::CM1))
	else {
		bail!("pool: non-canonical element");
	};
	if !TreeAccount(tree(ctx)?).has_root(&bytes32(&data[o::ROOT..o::ROOT + 32])) {
		bail!("pool: unknown root");
	}
	if nf_ids[0] == nf_ids[1] {
		bail!("pool: same nullifier twice");
	}
	let contract = ctx.contract;
	for (index, id) in [(2, nf_ids[0]), (3, nf_ids[1])] {
		if id == CONFIG_ID || id == TREE_ID {
			bail!("pool: wrong accounts");
		}
		let account = &ctx.accounts[index];
		if account.owner() != contract || account.id() != id || !account.is_writable() {
			bail!("pool: wrong accounts");
		}
	}
	// The verifier's, so the sequencer stages its chain with the pool's.
	let verifier = &ctx.accounts[4];
	if verifier.owner().0 != config.verifier || verifier.id() != VERIFIER_ACCOUNT_ID || verifier.is_writable() {
		bail!("pool: wrong accounts");
	}
	if !ctx.accounts[2].is_empty() || !ctx.accounts[3].is_empty() {
		bail!("pool: double spend");
	}
	let token = Address(config.token);
	let unit = unit(&config);
	if balance(&contract, &token) < (u128::from(amount) + u128::from(fee)) * unit {
		bail!("pool: pool balance too low");
	}
	if TreeAccount(tree(ctx)?).next_index() + 2 > MAX_LEAVES {
		bail!("pool: tree full");
	}

	let ct0 = &data[o::CT0..o::CT1];
	let ct1 = &data[o::CT1..o::PROOF];
	let message =
		binding_message(op, &config.pool_id, &recipient.0, &relayer.0, expiry_ms, &sha256(&[ct0]), &sha256(&[ct1]));
	let d = sha256(&[&message]);
	let pv = public_values(&root, &nf0, &nf1, &cm0, &cm1, amount, fee, &d);
	let proof = &data[o::PROOF..];
	let mut call = Vec::with_capacity(PV_BYTES + proof.len());
	call.extend_from_slice(&pv_to_bytes(&pv));
	call.extend_from_slice(proof);
	invoke(&Address(config.verifier), &[], &call);

	ctx.account(2)?.set(&[1])?;
	ctx.account(3)?.set(&[1])?;
	let (leaf, new_root) = append(tree(ctx)?, &[cm0, cm1])?;
	if op == OP_WITHDRAW {
		send(&recipient, &token, u128::from(amount) * unit, Some(MEMO));
	}
	if fee > 0 {
		send(&relayer, &token, u128::from(fee) * unit, Some(MEMO));
	}

	attribute(
		"event",
		if op == OP_WITHDRAW {
			"withdraw"
		} else {
			"transfer"
		},
	);
	attribute("anchor", hex(&data[o::ROOT..o::ROOT + 32]));
	attribute("nf0", hex(&nf_ids[0]));
	attribute("nf1", hex(&nf_ids[1]));
	attribute("leaf", leaf);
	attribute("cm0", hex(&data[o::CM0..o::CM0 + 32]));
	attribute("cm1", hex(&data[o::CM1..o::CM1 + 32]));
	attribute("ct0", base64(ct0));
	attribute("ct1", base64(ct1));
	attribute("fee", fee);
	attribute("relayer", hex(&relayer.0));
	attribute("expiry", expiry_ms);
	attribute("root", hex(&digest_to_bytes(&new_root)));
	if op == OP_WITHDRAW {
		attribute("recipient", hex(&recipient.0));
		attribute("amount", amount);
	}
	Ok(())
}

fn set_deposits(ctx: &mut Context) -> ContractResult {
	let open = match ctx.data {
		[OP_SET_DEPOSITS, 0] => false,
		[OP_SET_DEPOSITS, 1] => true,
		_ => bail!("pool: bad instruction"),
	};
	const _: () = assert!(SET_DEPOSITS_LEN == 2 && CONFIG_LEN == 177);
	check_accounts(ctx, &[(CONFIG_ID, true)], 1)?;
	let mut config = config(ctx)?;
	if !ctx.funds.is_empty() {
		bail!("pool: bad funds");
	}
	if ctx.caller.0 != config.admin {
		bail!("pool: not admin");
	}
	config.flags = (config.flags & !FLAG_DEPOSITS_OPEN) | u8::from(open);
	ctx.account(0)?.set(&config.to_bytes())?;
	attribute("event", "deposits");
	attribute(
		"open",
		if open {
			"1"
		} else {
			"0"
		},
	);
	Ok(())
}
