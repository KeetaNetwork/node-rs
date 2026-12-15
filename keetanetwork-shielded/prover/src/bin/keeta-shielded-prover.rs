//! Proves and verifies `keeta-spend-v1` from the command line.
//!
//!     keeta-shielded-prover prove <witness.json> <out.bin> [--seed <64 hex>]
//!     keeta-shielded-prover verify <data.bin>
//!     keeta-shielded-prover bench <witness.json> [count]
//!     keeta-shielded-prover example <witness.json>
//!
//! `out.bin` and `data.bin` hold the verifier contract's instruction data: the 64 public values (u32 LE), then
//! the proof. Without `--seed`, the prover's randomness comes from the operating system. Nothing secret is
//! printed.

use std::io::Read;
use std::process::ExitCode;
use std::time::Instant;

use keetanetwork_shielded_core::abi::pv_to_bytes;
use keetanetwork_shielded_core::encode::wide;
use keetanetwork_shielded_core::kdf::shake256;
use keetanetwork_shielded_core::note;
use keetanetwork_shielded_core::tree::{Frontier, Witness};
use keetanetwork_shielded_prover::json::{witness_from_json, witness_to_json};
use keetanetwork_shielded_prover::{InputWitness, OutputWitness, SpendWitness, check, prove_spend};

fn os_random() -> Result<[u8; 32], String> {
	let mut b = [0u8; 32];
	std::fs::File::open("/dev/urandom")
		.and_then(|mut f| f.read_exact(&mut b))
		.map_err(|e| format!("no operating system randomness: {e}"))?;
	Ok(b)
}

fn read_witness(path: &str) -> Result<SpendWitness, String> {
	let text = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
	let value = serde_json::from_str(&text).map_err(|e| format!("{path}: {e}"))?;
	witness_from_json(&value).map_err(|e| format!("{path}: {e}"))
}

fn prove(w: &SpendWitness, seeds: ([u8; 32], [u8; 32])) -> Result<(Vec<u8>, usize, u128), String> {
	let start = Instant::now();
	let (proof, pv) = prove_spend(w, seeds.0, seeds.1).map_err(|e| e.to_string())?;
	let ms = start.elapsed().as_millis();
	let mut data = pv_to_bytes(&pv).to_vec();
	data.extend_from_slice(&proof);
	Ok((data, proof.len(), ms))
}

fn seeds_from_hex(text: &str) -> Result<([u8; 32], [u8; 32]), String> {
	let b: [u8; 32] = hex::decode(text)
		.ok()
		.and_then(|b| b.try_into().ok())
		.ok_or("--seed: expected 64 hex digits")?;
	let mut mmcs = [0u8; 32];
	shake256(&[b"keeta-shielded-prover/mmcs-seed".as_slice(), &b].concat(), &mut mmcs);
	Ok((b, mmcs))
}

fn label(text: &str) -> [u8; 32] {
	let mut b = [0u8; 32];
	shake256(text.as_bytes(), &mut b);
	b
}

fn key(text: &str) -> [u32; 8] {
	let mut b = [0u8; 64];
	shake256(text.as_bytes(), &mut b);
	wide(&b)
}

/// Alice deposits 500 and 300, then sends 700 to Bob with 90 change and a fee of 10.
fn example() -> SpendWitness {
	let (alice_ask, alice_nk) = (key("example/alice/ask"), key("example/alice/nk"));
	let alice = note::owner_tag(&alice_ask, &alice_nk);
	let bob = note::owner_tag(&key("example/bob/ask"), &key("example/bob/nk"));
	let mut tree = Frontier::new();
	let notes = [(500u64, label("example/note/0")), (300, label("example/note/1"))];
	let mut witnesses: Vec<Witness> = Vec::new();
	for (value, rseed) in &notes {
		let cm = note::commit(*value, &alice, rseed).cm;
		let position = tree.append(&cm);
		for w in &mut witnesses {
			w.append(&cm);
		}
		witnesses.push(Witness::new(&tree, position));
	}
	let input = |i: usize| InputWitness {
		value: notes[i].0,
		ask: alice_ask,
		nk: alice_nk,
		rseed: notes[i].1,
		position: i as u32,
		path: witnesses[i].path(),
	};
	SpendWitness {
		inputs: [input(0), input(1)],
		outputs: [
			OutputWitness { value: 700, owner_tag: bob, rseed: label("example/out/0") },
			OutputWitness { value: 90, owner_tag: alice, rseed: label("example/out/1") },
		],
		amount: 0,
		fee: 10,
		d: label("example/d"),
		root: tree.root(),
	}
}

fn run(args: &[String]) -> Result<(), String> {
	match args
		.iter()
		.map(String::as_str)
		.collect::<Vec<_>>()
		.as_slice()
	{
		["prove", witness, out, rest @ ..] => {
			let seeds = match rest {
				[] => (os_random()?, os_random()?),
				["--seed", hex] => seeds_from_hex(hex)?,
				_ => return Err("usage: prove <witness.json> <out.bin> [--seed <64 hex>]".into()),
			};
			let (data, proof, ms) = prove(&read_witness(witness)?, seeds)?;
			std::fs::write(out, &data).map_err(|e| format!("{out}: {e}"))?;
			println!("proof {proof} bytes, instruction data {} bytes, {ms} ms", data.len());
			Ok(())
		}
		["verify", data] => {
			let data = std::fs::read(data).map_err(|e| format!("{data}: {e}"))?;
			let start = Instant::now();
			check(&data).map_err(|e| e.message().to_string())?;
			println!("verified in {} ms", start.elapsed().as_millis());
			Ok(())
		}
		["bench", witness, rest @ ..] => {
			let count: usize = match rest {
				[] => 10,
				[n] => n.parse().map_err(|_| "count: expected a number")?,
				_ => return Err("usage: bench <witness.json> [count]".into()),
			};
			let w = read_witness(witness)?;
			let (mut sizes, mut times) = (Vec::new(), Vec::new());
			for _ in 0..count {
				let (data, proof, ms) = prove(&w, (os_random()?, os_random()?))?;
				check(&data).map_err(|e| e.message().to_string())?;
				sizes.push(proof);
				times.push(ms);
			}
			let (min, max) = (sizes.iter().min().unwrap_or(&0), sizes.iter().max().unwrap_or(&0));
			let (tmin, tmax) = (times.iter().min().unwrap_or(&0), times.iter().max().unwrap_or(&0));
			println!("{count} proofs: {min} to {max} bytes, {tmin} to {tmax} ms");
			Ok(())
		}
		["example", out] => {
			let text = serde_json::to_string_pretty(&witness_to_json(&example())).map_err(|e| e.to_string())?;
			std::fs::write(out, text + "\n").map_err(|e| format!("{out}: {e}"))
		}
		_ => Err("usage: keeta-shielded-prover prove|verify|bench|example ...".into()),
	}
}

fn main() -> ExitCode {
	let args: Vec<String> = std::env::args().skip(1).collect();
	match run(&args) {
		Ok(()) => ExitCode::SUCCESS,
		Err(message) => {
			eprintln!("keeta-shielded-prover: {message}");
			ExitCode::FAILURE
		}
	}
}
