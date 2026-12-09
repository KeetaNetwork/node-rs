//! The verifier contract against the native verifier and an earlier build of
//! the contract (`KEETA_OLD_VERIFIER_ELF`): the same decision on fresh
//! proofs and on every kind of altered proof. Long; run it with
//! `cargo test --release --test contracts -- --ignored differential --nocapture`.

use keetanetwork_shielded_core::abi::{pv_to_bytes, PV_LEN};
use keetanetwork_shielded_verifier::Config as StarkConfig;
use serde_json::Value;

use super::*;

type Proof = p3_uni_stark::Proof<StarkConfig>;
type ChangeBinding<'a> = dyn Fn(&mut [u8; 32], &mut SpendFields) + 'a;

const P: u32 = 0x7f00_0001;

#[derive(Clone, Debug, PartialEq, Eq)]
enum Verdict {
	Accept,
	Reject(String),
}

impl Verdict {
	fn accepts(&self) -> bool {
		*self == Self::Accept
	}
}

fn contract_verdict(result: Result<LedgerOutcome, EngineError>) -> Verdict {
	match result {
		Ok(_) => Verdict::Accept,
		Err(EngineError::Contract { message }) => Verdict::Reject(message),
		Err(other) => Verdict::Reject(format!("{other:?}")),
	}
}

#[derive(Default)]
struct Tally {
	cases: usize,
	accepted: usize,
	divergences: Vec<String>,
	old_messages: usize,
	native_messages: usize,
	by_kind: std::collections::BTreeMap<&'static str, (usize, usize)>,
}

struct Judges {
	new: String,
	old: String,
	tally: Tally,
}

impl Judges {
	fn new(world: &mut World, new: String) -> Self {
		let path = std::env::var("KEETA_OLD_VERIFIER_ELF").expect("KEETA_OLD_VERIFIER_ELF: the earlier verifier ELF");
		let elf = std::fs::read(&path).unwrap_or_else(|error| panic!("reading {path}: {error}"));
		world
			.engine
			.store_code(&elf)
			.expect("store the earlier verifier");
		let old = generate_identifier_ref(150, KeyPairType::STORAGE, world.deployed).to_string();
		world.deployed += 1;
		world.host.deploy(&old, elf);
		Self { new, old, tally: Tally::default() }
	}

	fn judge(&mut self, world: &mut World, kind: &'static str, data: &[u8]) -> Verdict {
		let new = contract_verdict(verify_stark(world, &self.new, data.to_vec()));
		let old = contract_verdict(verify_stark(world, &self.old, data.to_vec()));
		let native = match keetanetwork_shielded_verifier::check(data) {
			Ok(()) => Verdict::Accept,
			Err(error) => Verdict::Reject(error.message().to_string()),
		};
		let tally = &mut self.tally;
		tally.cases += 1;
		let entry = tally.by_kind.entry(kind).or_default();
		entry.0 += 1;
		if new.accepts() {
			tally.accepted += 1;
			entry.1 += 1;
		}
		if new.accepts() != old.accepts() || new.accepts() != native.accepts() {
			tally
				.divergences
				.push(format!("{kind} ({} bytes): new {new:?}, old {old:?}, native {native:?}", data.len()));
		}
		if new != old {
			tally.old_messages += 1;
			if tally.old_messages <= 10 {
				println!("differential: {kind}: new {new:?}, old {old:?}");
			}
		}
		if new != native {
			tally.native_messages += 1;
			if tally.native_messages <= 10 {
				println!("differential: {kind}: new {new:?}, native {native:?}");
			}
		}
		new
	}
}

fn binding_digest(pool_id: &[u8; 32], fields: &SpendFields, ct0: &[u8; CT_LEN], ct1: &[u8; CT_LEN]) -> [u8; 32] {
	let message = binding_message(
		fields.op,
		pool_id,
		&fields.recipient,
		&fields.relayer,
		fields.expiry_ms,
		&sha256(&[ct0]),
		&sha256(&[ct1]),
	);
	sha256(&[&message])
}

fn public_values(pool: &Pool, spend: &Spend) -> [u32; PV_LEN] {
	spend
		.fields
		.public_values(&binding_digest(&pool.pool_id, &spend.fields, &spend.ct0, &spend.ct1))
}

fn verifier_data(pv: &[u32; PV_LEN], proof: &[u8]) -> Vec<u8> {
	let mut data = pv_to_bytes(pv).to_vec();
	data.extend_from_slice(proof);
	data
}

/// A spend of one or two of the pool's notes, of a random kind.
fn random_spend(pool: &mut Pool, round: usize) -> Spend {
	let carol = raw(&pool.world.carol.clone());
	let count = pool.notes.len();
	let first = pool.rng.below(count as u64) as usize;
	let holder = pool.notes[first].holder;
	let same: Vec<usize> = (0..count)
		.filter(|&i| i != first && pool.notes[i].holder == holder)
		.collect();
	let inputs = if round.is_multiple_of(3) || same.is_empty() {
		vec![first]
	} else {
		vec![first, same[pool.rng.below(same.len() as u64) as usize]]
	};
	let total: u64 = inputs.iter().map(|&i| pool.notes[i].value).sum();
	let relayed = round % 4 < 2;
	let relayer = if relayed {
		carol
	} else {
		ZERO_ADDRESS
	};
	let fee = if relayed {
		pool.rng.below(total.min(25) + 1)
	} else {
		0
	};
	let withdraw = round % 2 == 1 && total > fee;
	let (op, amount, recipient) = if withdraw {
		let amount = 1 + pool.rng.below((total - fee).div_ceil(3));
		(OP_WITHDRAW, amount, raw(&account(10 + (round % 5) as u8)))
	} else {
		(OP_TRANSFER, 0, ZERO_ADDRESS)
	};
	let left = total - fee - amount;
	let split = pool.rng.below(left + 1);
	let holders = [pool.rng.below(3) as usize, pool.rng.below(3) as usize];
	pool.prove(&inputs, [(holders[0], split), (holders[1], left - split)], op, amount, fee, recipient, relayer)
}

/// Every place in the proof's tree, by its path with the array indices kept.
fn leaves_and_arrays(value: &Value, path: &mut Vec<usize>, out: &mut Vec<(Vec<usize>, bool)>) {
	match value {
		Value::Array(items) => {
			out.push((path.clone(), true));
			for (i, item) in items.iter().enumerate() {
				path.push(i);
				leaves_and_arrays(item, path, out);
				path.pop();
			}
		}
		Value::Object(fields) => {
			for (i, (_, item)) in fields.iter().enumerate() {
				path.push(i);
				leaves_and_arrays(item, path, out);
				path.pop();
			}
		}
		_ => out.push((path.clone(), false)),
	}
}

fn at<'v>(value: &'v mut Value, path: &[usize]) -> &'v mut Value {
	path.iter().fold(value, |node, &i| match node {
		Value::Array(items) => &mut items[i],
		Value::Object(fields) => fields.values_mut().nth(i).expect("a field"),
		_ => panic!("a leaf has no children"),
	})
}

/// The path with array indices dropped: one shape per field of the proof.
fn shape(value: &Value, path: &[usize]) -> String {
	let mut node = value;
	let mut out = String::new();
	for &i in path {
		match node {
			Value::Array(items) => {
				out.push_str("[]");
				node = &items[i];
			}
			Value::Object(fields) => {
				let (name, item) = fields.iter().nth(i).expect("a field");
				out.push('.');
				out.push_str(name);
				node = item;
			}
			_ => unreachable!(),
		}
	}
	out
}

/// Proofs with one field of the decoded proof changed, re-encoded: each
/// field (by shape) at two places, its values changed, its lists shortened,
/// lengthened and emptied.
fn structural_mutations(proof: &[u8], rng: &mut Rng) -> Vec<Vec<u8>> {
	let decoded: Proof = postcard::from_bytes(proof).expect("a proof");
	assert_eq!(postcard::to_allocvec(&decoded).expect("encode"), proof, "postcard round trip");
	let tree = serde_json::to_value(&decoded).expect("as JSON");
	let mut places = Vec::new();
	leaves_and_arrays(&tree, &mut Vec::new(), &mut places);
	let mut shapes: std::collections::BTreeMap<(String, bool), Vec<Vec<usize>>> = Default::default();
	for (path, array) in places {
		shapes
			.entry((shape(&tree, &path), array))
			.or_default()
			.push(path);
	}
	let mut out = Vec::new();
	let mut changed = |change: &dyn Fn(&mut Value) -> bool, path: &[usize]| {
		let mut tree = tree.clone();
		if !change(at(&mut tree, path)) {
			return;
		}
		// A change the types cannot hold (an element out of range) is the
		// byte mutations' to cover.
		if let Ok(proof) = serde_json::from_value::<Proof>(tree) {
			out.push(postcard::to_allocvec(&proof).expect("encode"));
		}
	};
	for ((_, array), paths) in &shapes {
		let mut picks = vec![paths[0].clone()];
		if paths.len() > 1 {
			picks.push(paths[1 + rng.below(paths.len() as u64 - 1) as usize].clone());
		}
		for path in &picks {
			if *array {
				changed(
					&|node| match node {
						Value::Array(items) if !items.is_empty() => items.pop().is_some(),
						_ => false,
					},
					path,
				);
				changed(
					&|node| match node {
						Value::Array(items) if !items.is_empty() => {
							items.push(items[items.len() - 1].clone());
							true
						}
						_ => false,
					},
					path,
				);
				changed(
					&|node| match node {
						Value::Array(items) if items.len() > 1 => {
							items.swap(0, 1);
							items[0] != items[1]
						}
						_ => false,
					},
					path,
				);
				changed(
					&|node| match node {
						Value::Array(items) if !items.is_empty() => {
							items.clear();
							true
						}
						_ => false,
					},
					path,
				);
			} else {
				let edits: [fn(u64) -> u64; 3] = [|n| n ^ 1, |n| n + 1, |_| 0];
				for edit in edits {
					changed(
						&|node| match node.as_u64() {
							Some(n) if edit(n) != n => {
								*node = Value::from(edit(n));
								true
							}
							_ => false,
						},
						path,
					);
				}
			}
		}
	}
	out.retain(|mutated| mutated != proof);
	out
}

/// Proofs with bytes cut, added, removed, inserted and changed.
fn byte_mutations(proof: &[u8], rng: &mut Rng) -> Vec<Vec<u8>> {
	let n = proof.len();
	let mut out = Vec::new();
	let mut cuts = vec![0, 1, 2, 3, 4, 5, 8, 16, 32, 33, 64, 100, n / 4, n / 2, n - 33, n - 32, n - 5, n - 4, n - 1];
	cuts.extend((0..30).map(|_| rng.below(n as u64) as usize));
	out.extend(cuts.into_iter().map(|cut| proof[..cut].to_vec()));
	let mut long = vec![0u8; 1_000];
	rng.fill(&mut long);
	let mut tail32 = [0u8; 32];
	rng.fill(&mut tail32);
	for tail in [&[0u8][..], &[1], &[0xff], &[0; 4], &tail32, &long] {
		out.push([proof, tail].concat());
	}
	for _ in 0..20 {
		let at = rng.below(n as u64) as usize;
		let mut removed = proof.to_vec();
		removed.remove(at);
		out.push(removed);
		let mut inserted = proof.to_vec();
		inserted.insert(rng.below(n as u64 + 1) as usize, rng.next() as u8);
		out.push(inserted);
	}
	for _ in 0..200 {
		let mut flipped = proof.to_vec();
		flipped[rng.below(n as u64) as usize] ^= 1 << rng.below(8);
		out.push(flipped);
	}
	for _ in 0..50 {
		let mut set = proof.to_vec();
		set[rng.below(n as u64) as usize] = 0xff;
		out.push(set);
	}
	// The first length, written with a padding byte: postcard accepts it.
	if proof[0] < 0x80 {
		out.push([&[proof[0] | 0x80, 0][..], &proof[1..]].concat());
		out.push([&[proof[0] | 0x80, 0x80, 0][..], &proof[1..]].concat());
	}
	out.retain(|mutated| mutated != proof);
	out
}

/// Public values swapped, changed and out of range.
fn public_value_mutations(pv: &[u32; PV_LEN]) -> Vec<Vec<u8>> {
	let mut out = Vec::new();
	let swapped = |a: usize, b: usize| {
		let mut pv = *pv;
		for k in 0..8 {
			pv.swap(a + k, b + k);
		}
		pv
	};
	for (a, b) in [(8, 16), (24, 32), (8, 24), (0, 8)] {
		out.push(pv_to_bytes(&swapped(a, b)).to_vec());
	}
	for word in 0..PV_LEN {
		let mut changed = *pv;
		changed[word] = (changed[word] + 1) % P;
		out.push(pv_to_bytes(&changed).to_vec());
	}
	for word in [0, 40, 63] {
		let mut wide = *pv;
		wide[word] = P;
		out.push(pv_to_bytes(&wide).to_vec());
	}
	out
}

#[test]
#[ignore = "long: run with --ignored differential"]
fn differential_verifier_contract_matches_native_and_earlier_builds() {
	let (mut pool, _) = Pool::new(77);
	let mut judges = Judges::new(&mut pool.world, pool.verifier.clone());
	for (holder, value) in [(0, 900), (1, 800), (2, 700), (0, 600), (1, 500), (2, 400), (0, 300), (1, 200)] {
		pool.deposit(holder, value);
	}

	let mut kept = Vec::new();
	for round in 0..52 {
		let spend = random_spend(&mut pool, round);
		let pv = public_values(&pool, &spend);
		let kind = if spend.fields.op == OP_WITHDRAW {
			"fresh withdraw"
		} else {
			"fresh transfer"
		};
		let verdict = judges.judge(&mut pool.world, kind, &verifier_data(&pv, &spend.proof));
		assert!(verdict.accepts(), "round {round}: {verdict:?}");
		if round < 4 {
			kept.push((spend.clone(), pv));
		}
		pool.submit(&spend).expect("the spend as proven");
		pool.check_book();
		if pool.notes.len() < 4 {
			pool.deposit(round % 3, 1_000);
		}
	}
	println!("differential: 52 fresh proofs accepted by all three");

	let mut rng = Rng(0x5eed);
	let (other, other_pv) = kept[1].clone();
	for (spend, pv) in &kept {
		let world = &mut pool.world;
		for mutated in structural_mutations(&spend.proof, &mut rng) {
			judges.judge(world, "structural field", &verifier_data(pv, &mutated));
		}
		for mutated in byte_mutations(&spend.proof, &mut rng) {
			judges.judge(world, "bytes", &verifier_data(pv, &mutated));
		}
		for public in public_value_mutations(pv) {
			judges.judge(world, "public values", &[public, spend.proof.clone()].concat());
		}
		let full = verifier_data(pv, &spend.proof);
		for cut in [0, 1, 255, 256] {
			judges.judge(world, "public values cut", &full[..cut]);
		}
		if spend.proof != other.proof {
			judges.judge(world, "another proof's public values", &verifier_data(&other_pv, &spend.proof));
			judges.judge(world, "another spend's proof", &verifier_data(pv, &other.proof));
		}

		// What the binding digest covers, changed.
		let bound = |change: &ChangeBinding<'_>| {
			let (mut pool_id, mut fields) = (pool.pool_id, spend.fields.clone());
			change(&mut pool_id, &mut fields);
			let pv = fields.public_values(&binding_digest(&pool_id, &fields, &spend.ct0, &spend.ct1));
			verifier_data(&pv, &spend.proof)
		};
		let (dave, erin) = (raw(&account(4)), raw(&account(5)));
		let changes: [&ChangeBinding<'_>; 9] = [
			&|id, _| id[0] ^= 1,
			&|id, _| id[31] ^= 0x80,
			&|_, f| f.recipient = erin,
			&|_, f| {
				f.recipient = if f.recipient == ZERO_ADDRESS {
					dave
				} else {
					ZERO_ADDRESS
				}
			},
			&|_, f| {
				f.relayer = if f.relayer == ZERO_ADDRESS {
					dave
				} else {
					ZERO_ADDRESS
				}
			},
			&|_, f| f.relayer = erin,
			&|_, f| f.fee += 1,
			&|_, f| {
				f.op = if f.op == OP_WITHDRAW {
					OP_TRANSFER
				} else {
					OP_WITHDRAW
				}
			},
			&|_, f| f.expiry_ms += 1,
		];
		for change in changes {
			let data = bound(change);
			judges.judge(&mut pool.world, "binding", &data);
		}
	}

	let tally = &judges.tally;
	for (kind, (cases, accepted)) in &tally.by_kind {
		println!("differential: {kind}: {cases} cases, {accepted} accepted");
	}
	println!(
		"differential: {} cases, {} accepted, {} divergent decisions, {} different from the earlier build's \
		 messages, {} different from the native verifier's",
		tally.cases,
		tally.accepted,
		tally.divergences.len(),
		tally.old_messages,
		tally.native_messages
	);
	assert!(tally.divergences.is_empty(), "{:#?}", tally.divergences);
}
