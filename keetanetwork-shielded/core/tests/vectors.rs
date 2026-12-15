//! Builds every vector file of SPEC n from fixed inputs and compares it with `vectors/*.json`.
//! `KEETA_SHIELDED_WRITE_VECTORS=1 cargo test --test vectors` rewrites the files.

use keetanetwork_shielded_core::abi::{self, CT_LEN, SpendFields, ZERO_ADDRESS, events, state::Config};
use keetanetwork_shielded_core::encode::{digest_to_bytes, sha_to_felts};
use keetanetwork_shielded_core::kdf::shake256;
use keetanetwork_shielded_core::note::{self, Note};
use keetanetwork_shielded_core::tree::{Frontier, Witness, ZERO};
use keetanetwork_shielded_core::{Digest, P, address, config, domain, hpke, keys, poseidon2};
use p3_field::extension::QuinticTrinomialExtensionField;
use p3_field::{BasedVectorSpace, Field, PrimeCharacteristicRing, PrimeField32};
use p3_fri::{FriFoldingStrategy, TwoAdicFriFolding};
use p3_koala_bear::KoalaBear;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};

type F = KoalaBear;
type E = QuinticTrinomialExtensionField<F>;

const PHRASES: [&str; 2] = [
	"abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon art",
	"zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
];
const NETWORK: u64 = keys::NETWORK_TEST;
const POOL: [u8; 34] = [0x5a; 34];
const SALT: [u8; 32] = [0x17; 32];

fn hx(b: &[u8]) -> String {
	hex::encode(b)
}

fn dg(d: &Digest) -> String {
	hx(&digest_to_bytes(d))
}

fn prng(label: &str, n: usize) -> Vec<u8> {
	let mut out = vec![0u8; n];
	shake256(format!("vectors/{label}").as_bytes(), &mut out);
	out
}

fn arr<const N: usize>(label: &str) -> [u8; N] {
	prng(label, N).try_into().unwrap()
}

fn felts(label: &str, n: usize) -> Vec<u32> {
	prng(label, 8 * n)
		.chunks(8)
		.map(|c| (u64::from_le_bytes(c.try_into().unwrap()) % u64::from(P)) as u32)
		.collect()
}

fn digest(label: &str) -> Digest {
	felts(label, 8).try_into().unwrap()
}

/// KeetaNet `Account.seedFromPassphrase`: lowercase, no spaces, PBKDF2-HMAC-SHA256(p, salt = p, 64000, 32).
fn seed_from_phrase(phrase: &str) -> [u8; 32] {
	let clean: String = phrase.to_lowercase().replace(' ', "");
	let mut out = [0u8; 32];
	pbkdf2::pbkdf2_hmac::<Sha256>(clean.as_bytes(), clean.as_bytes(), 64000, &mut out);
	out
}

fn pool_id() -> [u8; 32] {
	Sha256::digest(abi::pool_id_preimage(NETWORK, &POOL, &SALT)).into()
}

fn poseidon2_vectors() -> Value {
	let mut states: Vec<[u32; 16]> = vec![
		[
			894848333, 1437655012, 1200606629, 1690012884, 71131202, 1749206695, 1717947831, 120589055, 19776022,
			42382981, 1831865506, 724844064, 171220207, 1299207443, 227047920, 1783754913,
		],
		[0; 16],
		[P - 1; 16],
		core::array::from_fn(|i| i as u32),
	];
	for i in 0..5 {
		states.push(felts(&format!("poseidon2/{i}"), 16).try_into().unwrap());
	}
	let cases: Vec<Value> = states
		.iter()
		.map(|s| {
			let mut o = *s;
			poseidon2::permute(&mut o);
			json!({ "input": s.to_vec(), "output": o.to_vec() })
		})
		.collect();
	json!({ "format": "KoalaBear Poseidon2 width 16, canonical u32 elements; the first case is Plonky3's known answer", "permute": cases })
}

fn hash_vectors() -> Value {
	let mut cases = Vec::new();
	for (name, dom) in [("OWNER", domain::OWNER), ("INNER", domain::INNER), ("CM", domain::CM), ("NF", domain::NF)] {
		for len in 1..=40usize {
			let x = felts(&format!("hash/{name}/{len}"), len);
			cases.push(
				json!({ "domain": dom, "domainName": name, "input": x, "output": poseidon2::hash(dom, &x).to_vec() }),
			);
		}
	}
	json!({ "format": "H(domain, input): elements as numbers", "hash": cases })
}

fn compress_vectors() -> Value {
	let mut pairs: Vec<(Digest, Digest)> = vec![([0; 8], [0; 8]), ([P - 1; 8], [P - 1; 8]), ([1; 8], [2; 8])];
	for i in 0..5 {
		pairs.push((digest(&format!("compress/{i}/l")), digest(&format!("compress/{i}/r"))));
	}
	let cases: Vec<Value> = pairs
		.iter()
		.map(|(l, r)| json!({ "left": l.to_vec(), "right": r.to_vec(), "output": poseidon2::compress(l, r).to_vec() }))
		.collect();
	json!({ "format": "C(left, right) = left + right + P(left || right)[0..8] + P(left || right)[8..16]", "compress": cases })
}

fn tree_vectors() -> Value {
	let mut f = Frontier::new();
	let mut ws: Vec<Witness> = Vec::new();
	let mut appends = Vec::new();
	for i in 0..10u32 {
		let leaf = digest(&format!("tree/{i}"));
		for w in &mut ws {
			w.append(&leaf);
		}
		assert_eq!(f.append(&leaf), i);
		ws.push(Witness::new(&f, i));
		let paths: Vec<Value> = ws
			.iter()
			.map(|w| {
				assert_eq!(w.root(), f.root());
				json!({ "position": w.position(), "path": w.path().iter().map(dg).collect::<Vec<_>>() })
			})
			.collect();
		appends.push(json!({
			"index": i,
			"leaf": dg(&leaf),
			"root": dg(&f.root()),
			"frontier": f.frontier().iter().map(dg).collect::<Vec<_>>(),
			"witnesses": paths,
		}));
	}
	json!({
		"format": "digests as 32-byte hex (8 u32 LE); path[k] is the sibling at level k; frontier[k] as SPEC e",
		"zero": ZERO.iter().map(dg).collect::<Vec<_>>(),
		"emptyRoot": dg(&ZERO[32]),
		"appends": appends,
	})
}

fn e_from(x: &[u32]) -> E {
	<E as BasedVectorSpace<F>>::from_basis_coefficients_fn(|i| F::new(x[i]))
}

fn e_to(e: &E) -> Vec<u32> {
	BasedVectorSpace::<F>::as_basis_coefficients_slice(e)
		.iter()
		.map(|x| x.as_canonical_u32())
		.collect()
}

fn ext_edge() -> Vec<Vec<u32>> {
	vec![
		vec![0; 5],
		vec![1, 0, 0, 0, 0],
		vec![P - 1; 5],
		vec![0, 0, 0, 0, 1],
		felts("field/e/0", 5),
		felts("field/e/1", 5),
	]
}

fn field_vectors() -> Value {
	let flat = |v: &[Vec<u32>]| v.concat();
	let mut cases = Vec::new();
	let a = ext_edge();
	let mut b = ext_edge();
	b.rotate_left(1);
	let base: Vec<u32> = vec![0, 1, P - 1, 2, felts("field/f", 1)[0], 3];
	let ea: Vec<E> = a.iter().map(|x| e_from(x)).collect();
	let eb: Vec<E> = b.iter().map(|x| e_from(x)).collect();
	let fb: Vec<F> = base.iter().map(|x| F::new(*x)).collect();
	let n = a.len();
	let elementwise = |name: &str, op: u32, f: &dyn Fn(E, E) -> E| {
		let out: Vec<Vec<u32>> = (0..n).map(|i| e_to(&f(ea[i], eb[i]))).collect();
		json!({ "op": op, "name": name, "n": n, "a": flat(&a), "b": flat(&b), "out": flat(&out) })
	};
	cases.push(elementwise("EXT_ADD", 1, &|x, y| x + y));
	cases.push(elementwise("EXT_SUB", 2, &|x, y| x - y));
	cases.push(elementwise("EXT_MUL", 3, &|x, y| x * y));
	let out: Vec<Vec<u32>> = (0..n).map(|i| e_to(&(ea[i] * fb[i]))).collect();
	cases.push(json!({ "op": 4, "name": "EXT_MUL_BASE", "n": n, "a": flat(&a), "b": base, "out": flat(&out) }));
	let inv_in: Vec<Vec<u32>> = a
		.iter()
		.filter(|x| x.iter().any(|v| *v != 0))
		.cloned()
		.collect();
	let inv_out: Vec<Vec<u32>> = inv_in.iter().map(|x| e_to(&e_from(x).inverse())).collect();
	cases.push(json!({ "op": 5, "name": "EXT_INV", "n": inv_in.len(), "a": flat(&inv_in), "out": flat(&inv_out) }));
	cases.push(json!({ "op": 5, "name": "EXT_INV", "n": 2, "a": flat(&[vec![1, 0, 0, 0, 0], vec![0; 5]]), "error": "zero to invert" }));
	let dot_base = ea.iter().zip(&fb).fold(E::ZERO, |s, (x, y)| s + *x * *y);
	cases.push(json!({ "op": 6, "name": "EXT_DOT_BASE", "n": n, "a": flat(&a), "b": base, "out": e_to(&dot_base) }));
	let dot = ea.iter().zip(&eb).fold(E::ZERO, |s, (x, y)| s + *x * *y);
	cases.push(json!({ "op": 7, "name": "EXT_DOT", "n": n, "a": flat(&a), "b": flat(&b), "out": e_to(&dot) }));
	let binv: Vec<u32> = vec![1, P - 1, 2, felts("field/inv", 1)[0]];
	let binv_out: Vec<u32> = binv
		.iter()
		.map(|x| F::new(*x).inverse().as_canonical_u32())
		.collect();
	cases.push(json!({ "op": 8, "name": "BASE_INV", "n": binv.len(), "a": binv, "out": binv_out }));
	cases.push(json!({ "op": 8, "name": "BASE_INV", "n": 2, "a": [5, 0], "error": "zero to invert" }));
	cases.push(json!({ "op": 1, "name": "EXT_ADD", "n": 1, "a": [P, 0, 0, 0, 0], "b": [0, 0, 0, 0, 0], "error": "non-canonical element" }));
	cases.push(json!({ "op": 3, "name": "EXT_MUL", "n": 1, "aliasing": "out = a", "a": a[4], "b": b[4], "out": e_to(&(ea[4] * eb[4])) }));

	let folding = TwoAdicFriFolding::<(), ()>(core::marker::PhantomData);
	let mut rows = Vec::new();
	let mut params = Vec::new();
	let mut outs = Vec::new();
	let mut i = 0;
	for k in 1..=3usize {
		for (log_height, index) in [(1usize, 0usize), (5, 3), (12, 1234), (20, 999_999)] {
			let beta: Vec<u32> = felts(&format!("field/fold/beta/{i}"), 5);
			let row: Vec<Vec<u32>> = (0..1 << k)
				.map(|j| felts(&format!("field/fold/{i}/{j}"), 5))
				.collect();
			let er: Vec<E> = row.iter().map(|x| e_from(x)).collect();
			let r: E =
				FriFoldingStrategy::<F, E>::fold_row(&folding, index, log_height, k, e_from(&beta), er.into_iter());
			rows.push(flat(&row));
			let mut p = beta.clone();
			p.extend([index as u32, log_height as u32, k as u32]);
			params.push(p);
			outs.push(e_to(&r));
			i += 1;
		}
	}
	cases.push(json!({ "op": 9, "name": "FRI_FOLD", "n": params.len(), "a": rows.concat(), "b": params.concat(), "out": outs.concat() }));
	json!({
		"format": "keeta_koalabear: E = 5 u32, coefficient of X^0 first, F[X]/(X^5 + X^2 - 1); FRI_FOLD b rows = beta 5, index, log_height, log_arity; a case with error must abort",
		"cases": cases,
	})
}

fn keys_vectors() -> Value {
	let mut cases = Vec::new();
	for phrase in PHRASES {
		let seed = seed_from_phrase(phrase);
		for network in [keys::NETWORK_TEST, keys::NETWORK_MAIN] {
			for account in [0u32, 1] {
				let k = keys::derive(&seed, network, account);
				let ikm = keys::ikm_kem(&seed, network, account);
				let text = address::encode(network, &k.owner_tag, &k.ek);
				assert_eq!(text.len(), address::TEXT_LEN);
				let (n, tag, ek) = address::decode(&text).unwrap();
				assert_eq!((n, tag, ek), (network, k.owner_tag, k.ek));
				cases.push(json!({
					"phrase": phrase,
					"seed": hx(&seed),
					"networkId": network.to_string(),
					"account": account,
					"ask": dg(&k.ask),
					"nk": dg(&k.nk),
					"ownerTag": dg(&k.owner_tag),
					"ikmKem": hx(&ikm),
					"dkSeed": hx(&k.dk_seed),
					"ekSha256": hx(&Sha256::digest(k.ek)),
					"address": text,
					"storeKey": hx(&keys::store_key(&seed, network, account)),
				}));
			}
		}
	}
	let k = keys::derive(&seed_from_phrase(PHRASES[0]), NETWORK, 0);
	let good = address::encode(NETWORK, &k.owner_tag, &k.ek);
	let mut flipped = address::to_bytes(NETWORK, &k.owner_tag, &k.ek);
	flipped[100] ^= 1;
	let bad = [
		("prefix", format!("ks2{}", &good[3..])),
		("checksum", format!("ks1{}", keetanetwork_shielded_core::text::base64url(&flipped))),
		("length", good[..good.len() - 1].to_string()),
		("encoding", format!("{}=", &good[..good.len() - 1])),
	];
	json!({
		"format": "seed = KeetaNet Account.seedFromPassphrase(phrase); digests as 32-byte hex; networkId decimal",
		"keys": cases,
		"badAddresses": bad.iter().map(|(why, t)| json!({ "reason": why, "text": t })).collect::<Vec<_>>(),
	})
}

fn sample_note(i: u32, owner_tag: Digest) -> Note {
	let memo = if i == 0 {
		note::memo_from_text("").unwrap()
	} else {
		note::memo_from_text(&format!("memo {i}")).unwrap()
	};
	Note {
		value: [0u64, 1, 1_000_000_000, u64::MAX][i as usize],
		owner_tag,
		rseed: arr(&format!("notes/rseed/{i}")),
		memo,
	}
}

fn notes_vectors() -> Value {
	let k = keys::derive(&seed_from_phrase(PHRASES[0]), NETWORK, 0);
	let cases: Vec<Value> = (0..4)
		.map(|i| {
			let n = sample_note(i, k.owner_tag);
			let c = n.commitment();
			let nfs: Vec<Value> = [0u32, 1, 0xdead_beef]
				.iter()
				.map(|p| json!({ "position": p, "nf": dg(&note::nullifier(&k.nk, &c.rho, *p)) }))
				.collect();
			json!({
				"value": n.value.to_string(),
				"ownerTag": dg(&n.owner_tag),
				"nk": dg(&k.nk),
				"rseed": hx(&n.rseed),
				"memo": hx(&n.memo),
				"rho": dg(&c.rho),
				"rcm": dg(&c.rcm),
				"inner": dg(&c.inner),
				"cm": dg(&c.cm),
				"nullifiers": nfs,
				"plaintext": hx(&n.plaintext()),
			})
		})
		.collect();
	json!({ "format": "keys from keys.json case 0 (first phrase, test network, account 0); value decimal", "notes": cases })
}

fn hpke_vectors() -> Value {
	let seed = seed_from_phrase(PHRASES[0]);
	let k = keys::derive(&seed, NETWORK, 0);
	let other = keys::derive(&seed, NETWORK, 1);
	let pid = pool_id();
	let info = hpke::info(NETWORK, &pid);
	let n = sample_note(2, k.owner_tag);
	let cm = digest_to_bytes(&n.cm());
	let ikm_e: [u8; 32] = arr("hpke/ikm_e");
	let pt = n.plaintext();
	let ct = hpke::seal(&k.ek, ikm_e, &info, &cm, &pt).unwrap();
	assert_eq!(hpke::open(&k.dk_seed, &info, &cm, &ct), Some(pt));
	let mut rejected = Vec::new();
	assert!(hpke::open(&other.dk_seed, &info, &cm, &ct).is_none());
	rejected.push(
		json!({ "reason": "wrong key", "dkSeed": hx(&other.dk_seed), "info": hx(&info), "cm": hx(&cm), "ct": hx(&ct) }),
	);
	let mut cm2 = cm;
	cm2[0] ^= 1;
	assert!(hpke::open(&k.dk_seed, &info, &cm2, &ct).is_none());
	rejected.push(
		json!({ "reason": "wrong aad", "dkSeed": hx(&k.dk_seed), "info": hx(&info), "cm": hx(&cm2), "ct": hx(&ct) }),
	);
	let info2 = hpke::info(keys::NETWORK_MAIN, &pid);
	assert!(hpke::open(&k.dk_seed, &info2, &cm, &ct).is_none());
	rejected.push(
		json!({ "reason": "wrong info", "dkSeed": hx(&k.dk_seed), "info": hx(&info2), "cm": hx(&cm), "ct": hx(&ct) }),
	);
	for at in [0usize, 1087, 1088, 1200, CT_LEN - 1] {
		let mut bad = ct;
		bad[at] ^= 0x80;
		assert!(hpke::open(&k.dk_seed, &info, &cm, &bad).is_none());
		rejected.push(json!({ "reason": format!("flipped byte {at}"), "dkSeed": hx(&k.dk_seed), "info": hx(&info), "cm": hx(&cm), "ct": hx(&bad) }));
	}
	json!({
		"format": "HPKE base, KEM 0x0041, KDF 0x0001, AEAD 0x0003; info = lp(label) || network u64 BE || pool_id; aad = cm",
		"seal": {
			"ek": hx(&k.ek),
			"ikmE": hx(&ikm_e),
			"networkId": NETWORK.to_string(),
			"poolId": hx(&pid),
			"info": hx(&info),
			"cm": hx(&cm),
			"plaintext": hx(&pt),
			"ct": hx(&ct),
			"dkSeed": hx(&k.dk_seed),
		},
		"rejected": rejected,
	})
}

fn spend_sample(op: u8) -> (SpendFields, [u8; CT_LEN], [u8; CT_LEN]) {
	let withdraw = op == abi::OP_WITHDRAW;
	let f = SpendFields {
		op,
		root: digest("spend/root"),
		nf0: digest("spend/nf0"),
		nf1: digest("spend/nf1"),
		cm0: digest("spend/cm0"),
		cm1: digest("spend/cm1"),
		amount: if withdraw {
			5_000_000
		} else {
			0
		},
		fee: 25,
		recipient: if withdraw {
			arr("spend/recipient")
		} else {
			ZERO_ADDRESS
		},
		relayer: arr("spend/relayer"),
		expiry_ms: 1_765_000_000_000,
	};
	(f, arr("spend/ct0"), arr("spend/ct1"))
}

fn binding_vectors() -> Value {
	let pid = pool_id();
	let cases: Vec<Value> = [abi::OP_TRANSFER, abi::OP_WITHDRAW]
		.iter()
		.map(|op| {
			let (f, ct0, ct1) = spend_sample(*op);
			let m = abi::binding_message(
				f.op,
				&pid,
				&f.recipient,
				&f.relayer,
				f.expiry_ms,
				&Sha256::digest(ct0).into(),
				&Sha256::digest(ct1).into(),
			);
			let d: [u8; 32] = Sha256::digest(m).into();
			let pv = f.public_values(&d);
			assert_eq!(pv[48..], sha_to_felts(&d));
			json!({
				"op": f.op,
				"root": dg(&f.root), "nf0": dg(&f.nf0), "nf1": dg(&f.nf1), "cm0": dg(&f.cm0), "cm1": dg(&f.cm1),
				"amount": f.amount.to_string(), "fee": f.fee.to_string(),
				"recipient": hx(&f.recipient), "relayer": hx(&f.relayer), "expiryMs": f.expiry_ms.to_string(),
				"ct0Sha256": hx(&Sha256::digest(ct0)), "ct1Sha256": hx(&Sha256::digest(ct1)),
				"message": hx(&m),
				"d": hx(&d),
				"publicValues": pv.to_vec(),
				"publicValuesBytes": hx(&abi::pv_to_bytes(&pv)),
			})
		})
		.collect();
	json!({
		"format": "pool_id = SHA-256(\"KEETA-SHIELDED-v1/pool\" || network u64 LE || pool 34 || salt 32); ct bytes are the prng ciphertexts of instructions.json",
		"networkId": NETWORK.to_string(),
		"pool": hx(&POOL),
		"salt": hx(&SALT),
		"poolIdPreimage": hx(&abi::pool_id_preimage(NETWORK, &POOL, &SALT)),
		"poolId": hx(&pid),
		"spends": cases,
	})
}

fn accounts(op: u8, nf0: Option<&Digest>, nf1: Option<&Digest>) -> Value {
	abi::accounts(op, nf0, nf1)
		.unwrap()
		.iter()
		.map(|(id, w)| json!({ "id": hx(id), "writable": w }))
		.collect()
}

fn instructions_vectors() -> Value {
	let init = abi::Init {
		token: arr("instr/token"),
		verifier: arr("instr/verifier"),
		network_id: NETWORK,
		salt: SALT,
		unit_exp: 9,
	};
	let inner = digest("instr/inner");
	let ct: [u8; CT_LEN] = arr("instr/ct");
	let proof = prng("instr/proof", 1000);
	let mut cases = vec![
		json!({ "op": "init", "data": hx(&init.to_bytes()), "accounts": accounts(abi::OP_INIT, None, None) }),
		json!({ "op": "deposit", "inner": dg(&inner), "ct": hx(&ct), "data": hx(&abi::deposit_instruction(&inner, &ct)), "accounts": accounts(abi::OP_DEPOSIT, None, None) }),
	];
	for op in [abi::OP_TRANSFER, abi::OP_WITHDRAW] {
		let (f, ct0, ct1) = spend_sample(op);
		let data = abi::spend_instruction(&f, &ct0, &ct1, &proof);
		assert_eq!(abi::Spend::parse(&data).unwrap().fields, f);
		cases.push(json!({
			"op": if op == abi::OP_WITHDRAW { "withdraw" } else { "transfer" },
			"ct0": hx(&ct0), "ct1": hx(&ct1), "proof": hx(&proof),
			"data": hx(&data),
			"accounts": accounts(op, Some(&f.nf0), Some(&f.nf1)),
		}));
	}
	for open in [false, true] {
		cases.push(json!({ "op": "setDeposits", "open": open, "data": hx(&abi::set_deposits_instruction(open)), "accounts": accounts(abi::OP_SET_DEPOSITS, None, None) }));
	}
	json!({
		"format": "data is the whole instruction (op byte first); accounts in order, all owned by the pool; spend fields as binding.json",
		"configId": hx(&abi::CONFIG_ID),
		"treeId": hx(&abi::TREE_ID),
		"instructions": cases,
	})
}

fn attrs(a: events::Attributes) -> Value {
	a.into_iter().map(|(k, v)| json!([k, v])).collect()
}

fn events_vectors() -> Value {
	let pid = pool_id();
	let mut f = Frontier::new();
	let token: [u8; 34] = arr("instr/token");
	let verifier: [u8; 34] = arr("instr/verifier");
	let init = events::init(&token, &verifier, NETWORK, &SALT, 9, &pid, &f.root());
	let inner = digest("instr/inner");
	let ct: [u8; CT_LEN] = arr("instr/ct");
	let cm = note::commit_inner(1_000, &inner);
	let leaf = f.append(&cm);
	let deposit = events::deposit(u64::from(leaf), &cm, &ct, 1_000, &f.root());
	let mut spends = Vec::new();
	for op in [abi::OP_TRANSFER, abi::OP_WITHDRAW] {
		let (s, ct0, ct1) = spend_sample(op);
		let first = f.append(&s.cm0);
		f.append(&s.cm1);
		spends.push(attrs(events::spend(&s, u64::from(first), &ct0, &ct1, &f.root())));
	}
	let config = Config {
		version: abi::VERSION,
		flags: abi::state::FLAG_DEPOSITS_OPEN,
		unit_exp: 9,
		network_id: NETWORK,
		token,
		verifier,
		admin: arr("events/admin"),
		salt: SALT,
		pool_id: pid,
	};
	json!({
		"format": "[key, value] pairs in order; hashes 64 hex, addresses 68 hex, ct standard base64, numbers decimal (amounts in pool units)",
		"init": attrs(init),
		"deposit": { "inner": dg(&inner), "amount": "1000", "attributes": attrs(deposit) },
		"transfer": spends[0],
		"withdraw": spends[1],
		"depositsClosed": attrs(events::deposits(false)),
		"config": hx(&config.to_bytes()),
	})
}

fn config_vectors() -> Value {
	let h: [u8; 32] = Sha256::digest(config::DESCRIPTOR.as_bytes()).into();
	assert_eq!(h, config::CONFIG_HASH);
	json!({
		"descriptor": config::DESCRIPTOR,
		"configHash": hx(&h),
		"airWidth": config::AIR_WIDTH,
		"degreeBits": config::DEGREE_BITS,
		"provisional": "width and degree_bits until the CIRCUIT track fixes the AIR",
	})
}

#[test]
fn vectors_match_the_published_files() {
	let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../vectors");
	let write = std::env::var_os("KEETA_SHIELDED_WRITE_VECTORS").is_some();
	let all = [
		("poseidon2", poseidon2_vectors()),
		("hash", hash_vectors()),
		("compress", compress_vectors()),
		("tree", tree_vectors()),
		("field", field_vectors()),
		("keys", keys_vectors()),
		("notes", notes_vectors()),
		("hpke", hpke_vectors()),
		("binding", binding_vectors()),
		("instructions", instructions_vectors()),
		("events", events_vectors()),
		("config", config_vectors()),
	];
	for (name, v) in all {
		let path = dir.join(format!("{name}.json"));
		if write {
			std::fs::write(&path, serde_json::to_string_pretty(&v).unwrap() + "\n").unwrap();
			continue;
		}
		let text = std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("missing {}", path.display()));
		let published: Value = serde_json::from_str(&text).unwrap();
		assert!(published == v, "{name}.json differs; regenerate with KEETA_SHIELDED_WRITE_VECTORS=1");
	}
}

#[test]
fn bad_addresses_are_refused() {
	let v = keys_vectors();
	for case in v["badAddresses"].as_array().unwrap() {
		assert!(address::decode(case["text"].as_str().unwrap()).is_err(), "{}", case["reason"]);
	}
	let k = &v["keys"][0];
	let text = k["address"].as_str().unwrap();
	assert_eq!(address::decode_for(text, keys::NETWORK_MAIN).err(), Some(address::AddressError::Network));
}

#[test]
fn field_ops_agree_with_plain_arithmetic() {
	let x = F::new(P - 1);
	assert_eq!((x * x).as_canonical_u32(), 1);
	let e = e_from(&[1, 2, 3, 4, 5]);
	assert_eq!(e * e.inverse(), E::ONE);
	let _ = F::ONE.halve();
}
