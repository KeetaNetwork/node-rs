use std::panic::{AssertUnwindSafe, catch_unwind};

use keetanetwork_shielded_core::abi::{self, Address, OP_TRANSFER, OP_WITHDRAW, ZERO_ADDRESS};
use keetanetwork_shielded_core::encode::wide;
use keetanetwork_shielded_core::tree::{Frontier, Witness, ZERO};
use sha2::{Digest as _, Sha256};

use super::*;

fn sha(parts: &[&[u8]]) -> [u8; 32] {
	let mut h = Sha256::new();
	for part in parts {
		h.update(part);
	}
	h.finalize().into()
}

fn bytes32(label: &str) -> [u8; 32] {
	sha(&[b"prover-tests/", label.as_bytes()])
}

fn digest(label: &str) -> Digest {
	let mut b = [0u8; 64];
	b[..32].copy_from_slice(&bytes32(&format!("{label}/0")));
	b[32..].copy_from_slice(&bytes32(&format!("{label}/1")));
	wide(&b)
}

#[derive(Clone, Copy)]
struct Wallet {
	ask: Digest,
	nk: Digest,
}

impl Wallet {
	fn new(name: &str) -> Self {
		Self { ask: digest(&format!("{name}/ask")), nk: digest(&format!("{name}/nk")) }
	}

	fn tag(&self) -> Digest {
		note::owner_tag(&self.ask, &self.nk)
	}
}

/// The pool's tree, with a witness for every leaf.
struct Ledger {
	frontier: Frontier,
	witnesses: Vec<Witness>,
}

impl Ledger {
	fn new() -> Self {
		Self { frontier: Frontier::new(), witnesses: Vec::new() }
	}

	fn append(&mut self, cm: &Digest) -> u32 {
		let position = self.frontier.append(cm);
		for w in &mut self.witnesses {
			w.append(cm);
		}
		self.witnesses.push(Witness::new(&self.frontier, position));
		position
	}

	/// A note for `owner` as a deposit makes it; returns its position.
	fn deposit(&mut self, owner: &Wallet, value: u64, rseed: [u8; 32]) -> u32 {
		self.append(&note::commit(value, &owner.tag(), &rseed).cm)
	}

	fn input(&self, owner: &Wallet, value: u64, rseed: [u8; 32], position: u32) -> InputWitness {
		InputWitness {
			value,
			ask: owner.ask,
			nk: owner.nk,
			rseed,
			position,
			path: self.witnesses[position as usize].path(),
		}
	}
}

fn dummy(owner: &Wallet, label: &str) -> InputWitness {
	InputWitness { value: 0, ask: owner.ask, nk: owner.nk, rseed: bytes32(label), position: 0, path: [[0; 8]; DEPTH] }
}

fn out(owner: &Wallet, value: u64, label: &str) -> OutputWitness {
	OutputWitness { value, owner_tag: owner.tag(), rseed: bytes32(label) }
}

/// What D binds (SPEC f).
#[derive(Clone)]
struct Binding {
	op: u8,
	network: u64,
	pool: Address,
	salt: [u8; 32],
	recipient: Address,
	relayer: Address,
	expiry: i64,
	ct0: Vec<u8>,
	ct1: Vec<u8>,
}

impl Binding {
	fn transfer() -> Self {
		Self {
			op: OP_TRANSFER,
			network: 0x5445_5354,
			pool: [0x5a; 34],
			salt: [0x17; 32],
			recipient: ZERO_ADDRESS,
			relayer: [0x33; 34],
			expiry: 1_800_000_000_000,
			ct0: vec![1; abi::CT_LEN],
			ct1: vec![2; abi::CT_LEN],
		}
	}

	fn withdraw() -> Self {
		Self { op: OP_WITHDRAW, recipient: [0x44; 34], ..Self::transfer() }
	}

	fn d(&self) -> [u8; 32] {
		let pool_id = sha(&[&abi::pool_id_preimage(self.network, &self.pool, &self.salt)]);
		sha(&[&abi::binding_message(
			self.op,
			&pool_id,
			&self.recipient,
			&self.relayer,
			self.expiry,
			&sha(&[&self.ct0]),
			&sha(&[&self.ct1]),
		)])
	}
}

/// Alice holds 500 and 300 at leaves 1 and 2 (leaf 0 is someone else's deposit).
struct Fixture {
	ledger: Ledger,
	alice: Wallet,
	bob: Wallet,
}

fn fixture() -> Fixture {
	let mut ledger = Ledger::new();
	let alice = Wallet::new("alice");
	let bob = Wallet::new("bob");
	let carol = Wallet::new("carol");
	ledger.deposit(&carol, 42, bytes32("carol/0"));
	assert_eq!(ledger.deposit(&alice, 500, bytes32("alice/0")), 1);
	assert_eq!(ledger.deposit(&alice, 300, bytes32("alice/1")), 2);
	ledger.deposit(&carol, 7, bytes32("carol/1"));
	Fixture { ledger, alice, bob }
}

/// Alice sends 700 to Bob: two real inputs, change 90, fee 10.
fn transfer(f: &Fixture) -> SpendWitness {
	SpendWitness {
		inputs: [
			f.ledger.input(&f.alice, 500, bytes32("alice/0"), 1),
			f.ledger.input(&f.alice, 300, bytes32("alice/1"), 2),
		],
		outputs: [out(&f.bob, 700, "out/bob"), out(&f.alice, 90, "out/change")],
		amount: 0,
		fee: 10,
		d: Binding::transfer().d(),
		root: f.ledger.frontier.root(),
	}
}

/// Alice withdraws 290 of her 300 publicly: one real input, a dummy input, change 0 to herself, fee 10.
fn withdraw(f: &Fixture) -> SpendWitness {
	SpendWitness {
		inputs: [f.ledger.input(&f.alice, 300, bytes32("alice/1"), 2), dummy(&f.alice, "dummy/0")],
		outputs: [out(&f.alice, 0, "out/zero"), out(&f.alice, 0, "out/zero2")],
		amount: 290,
		fee: 10,
		d: Binding::withdraw().d(),
		root: f.ledger.frontier.root(),
	}
}

fn seeds(n: u8) -> ([u8; 32], [u8; 32]) {
	([n; 32], [n.wrapping_add(100); 32])
}

fn prove_ok(w: &SpendWitness, n: u8) -> (Vec<u8>, [u32; PUBLIC_VALUES]) {
	let (a, b) = seeds(n);
	let (proof, pv) = prove_spend(w, a, b).expect("proves");
	assert_eq!(verify_spend(&pv, &proof), Ok(()));
	(proof, pv)
}

/// Builds the trace of `w` with no check, lets `tamper` change it and the public values, and asserts that the
/// result first breaks a constraint in `rows`, then that it either cannot be proven or its proof is refused.
fn assert_unprovable(
	w: &SpendWitness,
	rows: core::ops::RangeInclusive<usize>,
	tamper: impl FnOnce(&mut Trace, &mut [u32; PUBLIC_VALUES]),
) {
	let notes = [input_note(&w.inputs[0]), input_note(&w.inputs[1])];
	let mut pv = public_values_of(w, &notes);
	let mut t = trace_of(w, &notes, &pv);
	tamper(&mut t, &mut pv);
	let trace = t.matrix();
	let public: Vec<Val> = pv.iter().map(|&x| Val::new(x)).collect();
	let report = p3_air::check_all_constraints(&SpendAir, &trace, &public, Some(1));
	let first = report
		.failures
		.first()
		.expect("the tampered trace meets every constraint");
	assert!(
		rows.contains(&first.row),
		"first broken constraint {} at row {}, expected {rows:?}",
		first.constraint,
		first.row
	);
	let (a, b) = seeds(7);
	// Debug builds panic in Plonky3's own constraint check; release builds prove, and the proof must fail.
	if let Ok(Ok(proof)) = catch_unwind(AssertUnwindSafe(|| prove_trace(trace, &pv, a, b))) {
		assert_eq!(verify_spend(&pv, &proof), Err(VerifyError::ProofRejected));
	}
}

const LAST: usize = ROWS - 1;
const IN1: usize = INPUT_ROWS[1];
const OUT0: usize = OUTPUT_ROWS[0];
const OUT1: usize = OUTPUT_ROWS[1];
const ROOT0: usize = input::M0 + DEPTH - 1;
const ROOT1: usize = IN1 + ROOT0;

fn digest_at(pv: &[u32; PUBLIC_VALUES], at: usize) -> Digest {
	core::array::from_fn(|k| pv[at + k])
}

#[test]
fn permutation_rows_match_the_core_permutation() {
	let state: [u32; 16] = core::array::from_fn(|i| (i as u32 + 1) * 123_456_789 % air::P);
	let row = air::permutation_row(state.map(Val::new));
	let mut expected = state;
	poseidon2::permute(&mut expected);
	let output: Vec<u32> = row[col::OUT..col::OUT + 16]
		.iter()
		.map(|x| x.as_canonical_u32())
		.collect();
	assert_eq!(output, expected);
}

#[test]
fn the_declared_degree_is_the_inferred_one() {
	let layout = p3_uni_stark::AirLayout::from_air::<Val>(&SpendAir);
	let constraints = p3_uni_stark::AirConstraints::<Val>::evaluate(&SpendAir, layout);
	assert_eq!(constraints.max_constraint_degree(ROWS), 3);
}

#[test]
fn honest_traces_meet_every_constraint() {
	let f = fixture();
	for w in [transfer(&f), withdraw(&f)] {
		let (trace, pv) = build_trace(&w).expect("a valid witness");
		assert!(satisfies(&trace.matrix(), &pv));
	}
}

#[test]
fn a_transfer_of_two_deposited_notes_proves_and_verifies() {
	let f = fixture();
	let w = transfer(&f);
	let (proof, pv) = prove_ok(&w, 1);
	assert_eq!(digest_at(&pv, air::pv::ROOT), f.ledger.frontier.root());
	assert_eq!(digest_at(&pv, air::pv::NF0), note::nullifier(&f.alice.nk, &note::rho(&bytes32("alice/0")), 1));
	assert_eq!(digest_at(&pv, air::pv::CM0), note::commit(700, &f.bob.tag(), &bytes32("out/bob")).cm);
	let mut data = abi::pv_to_bytes(&pv).to_vec();
	data.extend_from_slice(&proof);
	assert_eq!(check(&data), Ok(()));
	assert!(proof.len() <= abi::PROOF_HARD_CAP, "{} bytes", proof.len());
}

#[test]
fn a_withdrawal_with_a_dummy_input_proves_and_verifies() {
	let f = fixture();
	prove_ok(&withdraw(&f), 2);
}

#[test]
fn transferred_notes_can_be_spent_again() {
	let mut f = fixture();
	let w = transfer(&f);
	let (_, pv) = prove_ok(&w, 3);
	let cm0 = digest_at(&pv, air::pv::CM0);
	let cm1 = digest_at(&pv, air::pv::CM1);
	let bob_leaf = f.ledger.append(&cm0);
	f.ledger.append(&cm1);
	let spend = SpendWitness {
		inputs: [f.ledger.input(&f.bob, 700, bytes32("out/bob"), bob_leaf), dummy(&f.bob, "dummy/bob")],
		outputs: [out(&f.bob, 600, "out/bob2"), out(&f.alice, 95, "out/alice2")],
		amount: 0,
		fee: 5,
		d: Binding::transfer().d(),
		root: f.ledger.frontier.root(),
	};
	prove_ok(&spend, 4);
}

#[test]
fn the_prover_refuses_bad_witnesses() {
	let f = fixture();
	let refused = |w: &SpendWitness| prove_spend(w, [1; 32], [2; 32]).err();

	let mut more = transfer(&f);
	more.outputs[0].value += 1;
	assert_eq!(refused(&more), Some(ProveError::Unbalanced));

	let mut twice = transfer(&f);
	twice.inputs[1] = twice.inputs[0].clone();
	twice.outputs[0].value = 900;
	assert_eq!(refused(&twice), Some(ProveError::SameNullifier));

	let mut thief = transfer(&f);
	thief.inputs[0].ask = f.bob.ask;
	assert_eq!(refused(&thief), Some(ProveError::NotInTree(0)));

	let mut stale = transfer(&f);
	stale.root = ZERO[32];
	assert_eq!(refused(&stale), Some(ProveError::NotInTree(0)));

	let mut overflow = transfer(&f);
	overflow.inputs[0].value = u64::MAX;
	overflow.outputs[0].value = u64::MAX;
	overflow.outputs[1].value = 290;
	assert_eq!(refused(&overflow), Some(ProveError::NotInTree(0)));

	// Outputs that only balance modulo 2^64.
	let mut wrapped = transfer(&f);
	wrapped.outputs[0].value = u64::MAX;
	wrapped.outputs[1].value = 801;
	wrapped.fee = 0;
	assert_eq!(refused(&wrapped), Some(ProveError::Unbalanced));

	let mut odd = transfer(&f);
	odd.outputs[1].owner_tag[0] = air::P;
	assert_eq!(refused(&odd), Some(ProveError::NonCanonical));
}

#[test]
fn value_creation_is_unprovable() {
	let f = fixture();
	let mut w = transfer(&f);
	w.outputs[0].value = 800;
	assert_unprovable(&w, LAST..=LAST, |_, _| {});
	let mut w = withdraw(&f);
	w.amount = 291;
	assert_unprovable(&w, LAST..=LAST, |_, _| {});
	// A dummy input (not in the tree) cannot carry value.
	let mut w = withdraw(&f);
	w.inputs[1].value = 1000;
	w.amount += 1000;
	assert_unprovable(&w, IN1 + input::C1..=IN1 + input::C1, |t, _| {
		for row in INPUT_ROWS[1] + input::C1..INPUT_ROWS[1] + input::LEN {
			t.set(row, col::REAL, Val::ZERO);
		}
	});
}

#[test]
fn another_spending_key_is_unprovable() {
	let f = fixture();
	let mut w = transfer(&f);
	w.inputs[0].ask = Wallet::new("mallory").ask;
	assert_unprovable(&w, ROOT0..=ROOT0, |_, _| {});
	let mut w = transfer(&f);
	w.inputs[1].nk = Wallet::new("mallory").nk;
	assert_unprovable(&w, ROOT1..=ROOT1, |_, _| {});
}

#[test]
fn a_wrong_nullifier_is_unprovable() {
	let f = fixture();
	let w = transfer(&f);
	// The nullifier of the same note at another position, or of another rho.
	let other_position = note::nullifier(&f.alice.nk, &note::rho(&bytes32("alice/0")), 3);
	assert_unprovable(&w, 2..=2, |_, pv| pv[air::pv::NF0..air::pv::NF0 + 8].copy_from_slice(&other_position));
	let other_rho = note::nullifier(&f.alice.nk, &note::rho(&bytes32("alice/9")), 2);
	assert_unprovable(&w, IN1 + 2..=IN1 + 2, |_, pv| pv[air::pv::NF1..air::pv::NF1 + 8].copy_from_slice(&other_rho));
	// A note spent at a position other than its own: membership fails there.
	let mut moved = transfer(&f);
	moved.inputs[0].position = 3;
	assert_unprovable(&moved, ROOT0..=ROOT0, |_, _| {});
}

#[test]
fn a_nullifier_for_another_position_than_the_membership_is_unprovable() {
	let f = fixture();
	let w = transfer(&f);
	// Membership at leaf 1 (its path and bits), the nullifier at leaf 3: a second nullifier for one note.
	let fake = 3u32;
	assert_unprovable(&w, input::N3..=ROOT0, |t, pv| {
		let [lo, hi] = limbs_u32(fake);
		let n2: [u32; 16] = core::array::from_fn(|k| t.get(input::N2, col::OUT + k).as_canonical_u32());
		t.permute(input::N3, chain([lo, hi, 0, 0, 0, 0, 0, 0], &n2));
		for row in input::N3..input::M0 + 16 {
			t.set(row, col::H, Val::new(hi));
		}
		for k in 0..input::M0 + DEPTH {
			if k < input::M0 {
				if k >= input::N3 {
					t.set(k, col::R, Val::new(lo));
				}
			} else {
				let level = k - input::M0;
				let limb = if level < 16 {
					lo
				} else {
					hi
				};
				t.set(k, col::R, Val::new(limb >> (level % 16)));
			}
		}
		let nf = note::nullifier(&f.alice.nk, &note::rho(&bytes32("alice/0")), fake);
		pv[air::pv::NF0..air::pv::NF0 + 8].copy_from_slice(&nf);
		fill_balance(t, pv);
	});
}

#[test]
fn an_input_outside_the_tree_is_unprovable() {
	let f = fixture();
	let mut w = transfer(&f);
	w.inputs[1].path[5][0] ^= 1;
	assert_unprovable(&w, ROOT1..=ROOT1, |_, _| {});
	let mut w = transfer(&f);
	w.inputs[0].rseed = bytes32("never deposited");
	assert_unprovable(&w, ROOT0..=ROOT0, |_, _| {});
}

#[test]
fn a_wrong_root_is_unprovable() {
	let f = fixture();
	let mut w = transfer(&f);
	w.root = ZERO[32];
	assert_unprovable(&w, ROOT0..=ROOT0, |_, _| {});
	let w = transfer(&f);
	assert_unprovable(&w, ROOT0..=ROOT0, |_, pv| pv[air::pv::ROOT] = (pv[air::pv::ROOT] + 1) % air::P);
}

#[test]
fn the_same_nullifier_twice_is_unprovable() {
	let f = fixture();
	let mut w = transfer(&f);
	w.inputs[1] = w.inputs[0].clone();
	w.outputs[0].value = 900;
	assert_unprovable(&w, LAST..=LAST, |_, _| {});
}

#[test]
fn values_of_two_to_the_64_or_more_are_unprovable() {
	let mut f = fixture();
	// Two notes of 2^63 make 2^64, which an output can only hold with a limb of 2^16.
	let half = 1u64 << 63;
	let p0 = f.ledger.deposit(&f.alice, half, bytes32("half/0"));
	let p1 = f.ledger.deposit(&f.alice, half, bytes32("half/1"));
	let w = SpendWitness {
		inputs: [
			f.ledger.input(&f.alice, half, bytes32("half/0"), p0),
			f.ledger.input(&f.alice, half, bytes32("half/1"), p1),
		],
		outputs: [out(&f.bob, 0, "big"), out(&f.alice, 0, "zero")],
		amount: 0,
		fee: 0,
		d: Binding::transfer().d(),
		root: f.ledger.frontier.root(),
	};
	assert_unprovable(&w, OUT0 + output::C2 + 3..=OUT0 + output::C2 + 3, |t, pv| {
		let cm = output_rows_with_limbs(t, OUTPUT_ROWS[0], &w.outputs[0], [0, 0, 0, 1 << 16]);
		pv[air::pv::CM0..air::pv::CM0 + 8].copy_from_slice(&cm);
		fill_balance(t, pv);
	});
	// One limb of 2^16 in place of a carry: the same integer, still refused.
	let w = withdraw(&f);
	assert_unprovable(&w, OUT1 + output::C2..=OUT1 + output::C2, |t, pv| {
		let mut limbs = limbs_u64(0);
		limbs[0] = 1 << 16;
		limbs[1] = air::P - 1;
		let cm = output_rows_with_limbs(t, OUTPUT_ROWS[1], &w.outputs[1], limbs);
		pv[air::pv::CM1..air::pv::CM1 + 8].copy_from_slice(&cm);
		fill_balance(t, pv);
	});
}

#[test]
fn changed_public_inputs_are_refused() {
	let f = fixture();
	let w = withdraw(&f);
	let (proof, pv) = prove_ok(&w, 5);
	let refused = |pv: [u32; PUBLIC_VALUES]| assert_eq!(verify_spend(&pv, &proof), Err(VerifyError::ProofRejected));
	let with_d = |b: Binding| {
		let mut changed = pv;
		changed[air::pv::D..].copy_from_slice(&keetanetwork_shielded_core::encode::sha_to_felts(&b.d()));
		assert_ne!(changed, pv);
		changed
	};
	refused(with_d(Binding { recipient: [0x45; 34], ..Binding::withdraw() }));
	refused(with_d(Binding { relayer: [0x34; 34], ..Binding::withdraw() }));
	refused(with_d(Binding { pool: [0x5b; 34], ..Binding::withdraw() }));
	refused(with_d(Binding { network: 0x5382, ..Binding::withdraw() }));
	refused(with_d(Binding { salt: [0x18; 32], ..Binding::withdraw() }));
	refused(with_d(Binding { expiry: 1_800_000_000_001, ..Binding::withdraw() }));
	refused(with_d(Binding { ct1: vec![3; abi::CT_LEN], ..Binding::withdraw() }));
	refused(with_d(Binding { op: OP_TRANSFER, ..Binding::withdraw() }));
	for (at, value) in [(air::pv::AMOUNT, 291), (air::pv::FEE, 9), (air::pv::FEE, 11)] {
		let mut changed = pv;
		changed[at] = value;
		refused(changed);
	}
	// Fee moved into the amount: the same total.
	let mut changed = pv;
	changed[air::pv::AMOUNT] = 300;
	changed[air::pv::FEE] = 0;
	refused(changed);
	for at in [air::pv::ROOT, air::pv::NF0, air::pv::NF1, air::pv::CM0, air::pv::CM1] {
		let mut changed = pv;
		changed[at + 3] = (changed[at + 3] + 1) % air::P;
		refused(changed);
	}
	// Out-of-range public values are not field elements.
	let mut large = pv;
	large[0] = air::P;
	assert_eq!(verify_spend(&large, &proof), Err(VerifyError::BadPublicValues));
}

#[test]
fn altered_proofs_are_refused() {
	let f = fixture();
	let (proof, pv) = prove_ok(&transfer(&f), 6);
	assert_eq!(verify_spend(&pv, &proof[..proof.len() - 1]), Err(VerifyError::BadProofEncoding));
	let mut longer = proof.clone();
	longer.push(0);
	assert_eq!(verify_spend(&pv, &longer), Err(VerifyError::BadProofEncoding));
	for offset in (0..proof.len()).step_by(2_003) {
		let mut flipped = proof.clone();
		flipped[offset] ^= 0x10;
		assert!(verify_spend(&pv, &flipped).is_err(), "flipped byte {offset} accepted");
	}
	// Another valid proof does not verify other public values.
	let (other, other_pv) = prove_ok(&withdraw(&f), 7);
	assert_ne!(other_pv, pv);
	assert!(verify_spend(&pv, &other).is_err());
}

/// `vectors/spend.json` and `vectors/proofs/*.bin`: fixed-seed proofs, which every build (wasm32 included) must
/// reproduce byte for byte. `KEETA_SHIELDED_WRITE_VECTORS=1` rewrites them.
#[cfg(feature = "cli")]
#[test]
fn fixed_seed_proofs_match_the_vectors() {
	use serde_json::json;
	let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors");
	let f = fixture();
	let mut cases = Vec::new();
	for (name, w, (rng_seed, mmcs_seed)) in [("transfer", transfer(&f), seeds(11)), ("withdraw", withdraw(&f), seeds(12))] {
		let (proof, pv) = prove_spend(&w, rng_seed, mmcs_seed).expect("proves");
		let mut data = abi::pv_to_bytes(&pv).to_vec();
		data.extend_from_slice(&proof);
		assert_eq!(check(&data), Ok(()));
		let file = dir.join(format!("proofs/{name}.bin"));
		if std::env::var_os("KEETA_SHIELDED_WRITE_VECTORS").is_some() {
			std::fs::create_dir_all(file.parent().expect("a folder")).expect("creates the folder");
			std::fs::write(&file, &data).expect("writes the proof");
		} else {
			let stored = std::fs::read(&file).expect("reads the proof");
			assert_eq!(check(&stored), Ok(()));
			assert!(stored == data, "{name}: the proof differs from {}", file.display());
		}
		cases.push(json!({
			"name": name,
			"witness": json::witness_to_json(&w),
			"rngSeed": hex::encode(rng_seed),
			"mmcsSeed": hex::encode(mmcs_seed),
			"publicValues": hex::encode(abi::pv_to_bytes(&pv)),
			"proofLength": proof.len(),
			"proofSha256": hex::encode(sha(&[&proof])),
			"file": format!("proofs/{name}.bin"),
		}));
	}
	let text = serde_json::to_string_pretty(&json!({ "configHash": hex::encode(CONFIG_HASH), "cases": cases })).expect("serializes") + "\n";
	let file = dir.join("spend.json");
	if std::env::var_os("KEETA_SHIELDED_WRITE_VECTORS").is_some() {
		std::fs::write(&file, text).expect("writes spend.json");
	} else {
		assert_eq!(std::fs::read_to_string(&file).expect("reads spend.json"), text);
	}
}
