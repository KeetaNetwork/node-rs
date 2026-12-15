//! The JSON form of a witness, for the command line: digests and byte strings as lowercase hex (digests in their
//! 32-byte form), u64 as decimal strings, positions as numbers.
//!
//! ```json
//! { "inputs": [{ "value": "500", "ask": "..", "nk": "..", "rseed": "..", "position": 1, "path": ["..", 32 entries] }, ..],
//!   "outputs": [{ "value": "700", "owner_tag": "..", "rseed": ".." }, ..],
//!   "amount": "0", "fee": "10", "d": "..", "root": ".." }
//! ```

use keetanetwork_shielded_core::Digest;
use keetanetwork_shielded_core::encode::{digest_from_slice, digest_to_bytes};
use serde_json::{Value, json};

use crate::{InputWitness, OutputWitness, SpendWitness};

fn field<'a>(v: &'a Value, key: &str) -> Result<&'a Value, String> {
	v.get(key).ok_or_else(|| format!("missing {key}"))
}

fn bytes32(v: &Value, key: &str) -> Result<[u8; 32], String> {
	let text = field(v, key)?
		.as_str()
		.ok_or_else(|| format!("{key}: expected a hex string"))?;
	let b = hex::decode(text).map_err(|_| format!("{key}: not hex"))?;
	b.try_into()
		.map_err(|_| format!("{key}: expected 32 bytes"))
}

fn digest_of(text: &Value, key: &str) -> Result<Digest, String> {
	let text = text
		.as_str()
		.ok_or_else(|| format!("{key}: expected a hex string"))?;
	let b = hex::decode(text).map_err(|_| format!("{key}: not hex"))?;
	digest_from_slice(&b).ok_or_else(|| format!("{key}: expected 32 bytes of canonical elements"))
}

fn digest(v: &Value, key: &str) -> Result<Digest, String> {
	digest_of(field(v, key)?, key)
}

fn u64_of(v: &Value, key: &str) -> Result<u64, String> {
	let value = field(v, key)?;
	match value {
		Value::String(s) if !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit()) => {
			s.parse().map_err(|_| format!("{key}: out of range"))
		}
		Value::Number(n) => n.as_u64().ok_or_else(|| format!("{key}: expected a u64")),
		_ => Err(format!("{key}: expected a decimal string")),
	}
}

fn hex_digest(d: &Digest) -> Value {
	Value::String(hex::encode(digest_to_bytes(d)))
}

fn pair<T>(v: &Value, key: &str, parse: impl Fn(&Value) -> Result<T, String>) -> Result<[T; 2], String> {
	let list = field(v, key)?
		.as_array()
		.ok_or_else(|| format!("{key}: expected an array"))?;
	if list.len() != 2 {
		return Err(format!("{key}: expected 2 entries"));
	}
	Ok([parse(&list[0])?, parse(&list[1])?])
}

pub fn witness_from_json(v: &Value) -> Result<SpendWitness, String> {
	let inputs = pair(v, "inputs", |i| {
		let path = field(i, "path")?
			.as_array()
			.ok_or("path: expected an array")?;
		if path.len() != keetanetwork_shielded_air::DEPTH {
			return Err("path: expected 32 digests".into());
		}
		let mut nodes = [[0u32; 8]; keetanetwork_shielded_air::DEPTH];
		for (node, text) in nodes.iter_mut().zip(path) {
			*node = digest_of(text, "path")?;
		}
		let position = u64_of(i, "position")?;
		Ok(InputWitness {
			value: u64_of(i, "value")?,
			ask: digest(i, "ask")?,
			nk: digest(i, "nk")?,
			rseed: bytes32(i, "rseed")?,
			position: u32::try_from(position).map_err(|_| "position: out of range")?,
			path: nodes,
		})
	})?;
	let outputs = pair(v, "outputs", |o| {
		Ok(OutputWitness {
			value: u64_of(o, "value")?,
			owner_tag: digest(o, "owner_tag")?,
			rseed: bytes32(o, "rseed")?,
		})
	})?;
	Ok(SpendWitness {
		inputs,
		outputs,
		amount: u64_of(v, "amount")?,
		fee: u64_of(v, "fee")?,
		d: bytes32(v, "d")?,
		root: digest(v, "root")?,
	})
}

pub fn witness_to_json(w: &SpendWitness) -> Value {
	let input = |i: &InputWitness| {
		json!({
			"value": i.value.to_string(),
			"ask": hex_digest(&i.ask),
			"nk": hex_digest(&i.nk),
			"rseed": hex::encode(i.rseed),
			"position": i.position,
			"path": i.path.iter().map(hex_digest).collect::<Vec<_>>(),
		})
	};
	let output = |o: &OutputWitness| json!({ "value": o.value.to_string(), "owner_tag": hex_digest(&o.owner_tag), "rseed": hex::encode(o.rseed) });
	json!({
		"inputs": w.inputs.iter().map(input).collect::<Vec<_>>(),
		"outputs": w.outputs.iter().map(output).collect::<Vec<_>>(),
		"amount": w.amount.to_string(),
		"fee": w.fee.to_string(),
		"d": hex::encode(w.d),
		"root": hex_digest(&w.root),
	})
}
