//! WebAssembly bindings of the shielded pool for the wallet and the relayer (SPEC j). Bytes are `Uint8Array`,
//! u64 and i64 are `bigint`. Nothing here logs or keeps a key.

use js_sys::{Array, Object, Reflect, Uint8Array};
use keetanetwork_shielded_core::abi::{self, Address, CT_LEN, PV_BYTES, SpendFields};
use keetanetwork_shielded_core::encode::{digest_from_slice, digest_to_bytes};
use keetanetwork_shielded_core::hpke::{EK_LEN, Opener};
use keetanetwork_shielded_core::note::{MEMO_LEN, PLAINTEXT_LEN};
use keetanetwork_shielded_core::{Digest, address, config, hpke, keys, note, tree};
use keetanetwork_shielded_prover::{InputWitness, OutputWitness, SpendWitness};
use sha2::{Digest as _, Sha256};
use wasm_bindgen::prelude::*;

type Res<T> = Result<T, JsError>;

/// Zeroes every heap block as it is freed, so keys, witnesses, traces and the prover's buffers derived from them do not
/// outlive their job in linear memory. Stack residue is left to the caller, which drops the whole instance after a job.
#[cfg(target_arch = "wasm32")]
mod zeroing {
	use std::alloc::{GlobalAlloc, Layout, System};

	struct ZeroOnFree;

	// SAFETY: forwards to System and only writes zeros over a block it still owns before freeing it.
	unsafe impl GlobalAlloc for ZeroOnFree {
		unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
			unsafe { System.alloc(layout) }
		}

		unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
			unsafe { System.alloc_zeroed(layout) }
		}

		unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
			unsafe {
				core::ptr::write_bytes(ptr, 0, layout.size());
				core::hint::black_box(ptr);
				System.dealloc(ptr, layout);
			}
		}
	}

	#[global_allocator]
	static ALLOCATOR: ZeroOnFree = ZeroOnFree;
}

fn arr<const N: usize>(b: &[u8], what: &str) -> Res<[u8; N]> {
	b.try_into()
		.map_err(|_| JsError::new(&format!("{what}: expected {N} bytes, got {}", b.len())))
}

fn digest(b: &[u8], what: &str) -> Res<Digest> {
	digest_from_slice(b).ok_or_else(|| JsError::new(&format!("{what}: expected 32 bytes of canonical elements")))
}

fn bytes(b: &[u8]) -> JsValue {
	Uint8Array::from(b).into()
}

fn object(entries: &[(&str, JsValue)]) -> Res<Object> {
	let o = Object::new();
	for (k, v) in entries {
		Reflect::set(&o, &JsValue::from_str(k), v).map_err(|_| JsError::new("cannot build result"))?;
	}
	Ok(o)
}

fn get(o: &JsValue, key: &str) -> Res<JsValue> {
	Reflect::get(o, &JsValue::from_str(key)).map_err(|_| JsError::new(&format!("missing {key}")))
}

fn get_bytes(o: &JsValue, key: &str) -> Res<Vec<u8>> {
	let v = get(o, key)?;
	v.dyn_ref::<Uint8Array>()
		.map(Uint8Array::to_vec)
		.ok_or_else(|| JsError::new(&format!("{key}: expected a Uint8Array")))
}

fn get_u64(o: &JsValue, key: &str) -> Res<u64> {
	let v = get(o, key)?;
	if let Some(n) = v.as_f64()
		&& n >= 0.0
		&& n.fract() == 0.0
		&& n <= 9_007_199_254_740_991.0
	{
		return Ok(n as u64);
	}
	u64::try_from(v).map_err(|_| JsError::new(&format!("{key}: expected a non-negative integer")))
}

fn get_i64(o: &JsValue, key: &str) -> Res<i64> {
	let v = get(o, key)?;
	if let Some(n) = v.as_f64()
		&& n.fract() == 0.0
		&& n.abs() <= 9_007_199_254_740_991.0
	{
		return Ok(n as i64);
	}
	i64::try_from(v).map_err(|_| JsError::new(&format!("{key}: expected an integer")))
}

#[wasm_bindgen]
pub fn version() -> String {
	concat!("keetanetwork-shielded-wasm/", env!("CARGO_PKG_VERSION")).into()
}

#[wasm_bindgen(js_name = configHash)]
pub fn config_hash() -> Vec<u8> {
	config::CONFIG_HASH.to_vec()
}

/// `{ ask, nk, ownerTag, dkSeed, ek }` (32, 32, 32, 64 and 1,184 bytes).
#[wasm_bindgen(js_name = deriveKeys)]
pub fn derive_keys(seed: &[u8], network_id: u64, account: u32) -> Res<Object> {
	let k = keys::derive(&arr(seed, "seed")?, network_id, account);
	object(&[
		("ask", bytes(&digest_to_bytes(&k.ask))),
		("nk", bytes(&digest_to_bytes(&k.nk))),
		("ownerTag", bytes(&digest_to_bytes(&k.owner_tag))),
		("dkSeed", bytes(&k.dk_seed)),
		("ek", bytes(&k.ek)),
	])
}

#[wasm_bindgen(js_name = storeKey)]
pub fn store_key(seed: &[u8], network_id: u64, account: u32) -> Res<Vec<u8>> {
	Ok(keys::store_key(&arr(seed, "seed")?, network_id, account).to_vec())
}

#[wasm_bindgen(js_name = addressEncode)]
pub fn address_encode(network_id: u64, owner_tag: &[u8], ek: &[u8]) -> Res<String> {
	Ok(address::encode(network_id, &digest(owner_tag, "ownerTag")?, &arr(ek, "ek")?))
}

/// `{ networkId, ownerTag, ek }`; throws on a bad prefix, encoding, version, checksum or key.
#[wasm_bindgen(js_name = addressDecode)]
pub fn address_decode(text: &str) -> Res<Object> {
	let (n, tag, ek) = address::decode(text).map_err(|e| JsError::new(&format!("address: {e:?}")))?;
	object(&[("networkId", JsValue::from(n)), ("ownerTag", bytes(&digest_to_bytes(&tag))), ("ek", bytes(&ek))])
}

#[wasm_bindgen(js_name = poolId)]
pub fn pool_id(network_id: u64, pool: &[u8], salt: &[u8]) -> Res<Vec<u8>> {
	let m = abi::pool_id_preimage(network_id, &arr(pool, "pool")?, &arr(salt, "salt")?);
	Ok(Sha256::digest(m).to_vec())
}

/// `{ rho, rcm, inner, cm }`.
#[wasm_bindgen(js_name = noteCommit)]
pub fn note_commit(value: u64, owner_tag: &[u8], rseed: &[u8]) -> Res<Object> {
	let c = note::commit(value, &digest(owner_tag, "ownerTag")?, &arr(rseed, "rseed")?);
	object(&[
		("rho", bytes(&digest_to_bytes(&c.rho))),
		("rcm", bytes(&digest_to_bytes(&c.rcm))),
		("inner", bytes(&digest_to_bytes(&c.inner))),
		("cm", bytes(&digest_to_bytes(&c.cm))),
	])
}

#[wasm_bindgen]
pub fn nullifier(nk: &[u8], rho: &[u8], position: u32) -> Res<Vec<u8>> {
	Ok(digest_to_bytes(&note::nullifier(&digest(nk, "nk")?, &digest(rho, "rho")?, position)).to_vec())
}

/// The 256 memo bytes for a text (empty text: no memo). Throws over 256 bytes of UTF-8.
#[wasm_bindgen(js_name = memoFromText)]
pub fn memo_from_text(text: &str) -> Res<Vec<u8>> {
	note::memo_from_text(text)
		.map(|m| m.to_vec())
		.ok_or_else(|| JsError::new("memo: over 256 bytes"))
}

/// The memo's text, or an empty string for no memo or a memo that is not UTF-8.
#[wasm_bindgen(js_name = memoText)]
pub fn memo_text(memo: &[u8]) -> Res<String> {
	let m: [u8; MEMO_LEN] = arr(memo, "memo")?;
	Ok(core::str::from_utf8(note::memo_payload(&m))
		.map(str::to_owned)
		.unwrap_or_default())
}

#[wasm_bindgen(js_name = notePlaintext)]
pub fn note_plaintext(value: u64, rseed: &[u8], memo: &[u8]) -> Res<Vec<u8>> {
	Ok(note::plaintext(value, &arr(rseed, "rseed")?, &arr(memo, "memo")?).to_vec())
}

/// `{ value, rseed, memo }`; throws on an unknown version.
#[wasm_bindgen(js_name = notePlaintextParse)]
pub fn note_plaintext_parse(pt: &[u8]) -> Res<Object> {
	let (value, rseed, memo) =
		note::parse_plaintext(&arr(pt, "plaintext")?).ok_or_else(|| JsError::new("plaintext: unknown version"))?;
	object(&[("value", JsValue::from(value)), ("rseed", bytes(&rseed)), ("memo", bytes(&memo))])
}

/// `ikmE` must be 32 fresh random bytes.
#[wasm_bindgen(js_name = noteSeal)]
pub fn note_seal(ek: &[u8], ikm_e: &[u8], network_id: u64, pool_id: &[u8], cm: &[u8], pt: &[u8]) -> Res<Vec<u8>> {
	let info = hpke::info(network_id, &arr(pool_id, "poolId")?);
	let ek: [u8; EK_LEN] = arr(ek, "ek")?;
	let ct = hpke::seal(&ek, arr(ikm_e, "ikmE")?, &info, &arr(cm, "cm")?, &arr(pt, "plaintext")?)
		.ok_or_else(|| JsError::new("seal: invalid encapsulation key"))?;
	Ok(ct.to_vec())
}

/// The plaintext, or undefined when the ciphertext does not open.
#[wasm_bindgen(js_name = noteOpen)]
pub fn note_open(dk_seed: &[u8], network_id: u64, pool_id: &[u8], cm: &[u8], ct: &[u8]) -> Res<Option<Vec<u8>>> {
	let info = hpke::info(network_id, &arr(pool_id, "poolId")?);
	let ct: [u8; CT_LEN] = arr(ct, "ct")?;
	Ok(hpke::open(&arr(dk_seed, "dkSeed")?, &info, &arr(cm, "cm")?, &ct).map(|p| p.to_vec()))
}

/// Trial-decrypts `events` (`{ leaf, cm, ct }`) and returns the notes this key owns, as
/// `{ leaf, value, rseed, memo, nf }`. A note counts only if it opens, has version 1 and its cm recomputes.
#[wasm_bindgen(js_name = scanBatch)]
pub fn scan_batch(
	dk_seed: &[u8],
	owner_tag: &[u8],
	nk: &[u8],
	network_id: u64,
	pool_id: &[u8],
	events: Array,
) -> Res<Array> {
	let opener = Box::new(Opener::new(&arr(dk_seed, "dkSeed")?));
	let tag = digest(owner_tag, "ownerTag")?;
	let nk = digest(nk, "nk")?;
	let info = hpke::info(network_id, &arr(pool_id, "poolId")?);
	let out = Array::new();
	for e in events.iter() {
		let leaf = u32::try_from(get_u64(&e, "leaf")?).map_err(|_| JsError::new("leaf: out of range"))?;
		let cm: [u8; 32] = arr(&get_bytes(&e, "cm")?, "cm")?;
		let ct: [u8; CT_LEN] = arr(&get_bytes(&e, "ct")?, "ct")?;
		let Some(mut pt) = opener.open(&info, &cm, &ct) else {
			continue;
		};
		let parsed = note::parse_plaintext(&pt);
		pt.fill(0);
		let Some((value, rseed, memo)) = parsed else {
			continue;
		};
		let c = note::commit(value, &tag, &rseed);
		if digest_to_bytes(&c.cm) != cm {
			continue;
		}
		let nf = note::nullifier(&nk, &c.rho, leaf);
		let found = object(&[
			("leaf", JsValue::from(leaf)),
			("value", JsValue::from(value)),
			("rseed", bytes(&rseed)),
			("memo", bytes(&memo)),
			("nf", bytes(&digest_to_bytes(&nf))),
		])?;
		out.push(&found);
	}
	Ok(out)
}

/// The commitment tree's frontier.
#[wasm_bindgen]
pub struct Tree(tree::Frontier);

#[wasm_bindgen]
impl Tree {
	#[wasm_bindgen(constructor)]
	pub fn new() -> Self {
		Self(tree::Frontier::new())
	}

	#[wasm_bindgen(js_name = fromBytes)]
	pub fn from_bytes(b: &[u8]) -> Res<Tree> {
		tree::Frontier::from_bytes(b)
			.map(Self)
			.map_err(|_| JsError::new("tree: bad encoding"))
	}

	#[wasm_bindgen(js_name = toBytes)]
	pub fn to_bytes(&self) -> Vec<u8> {
		self.0.to_bytes()
	}

	/// Appends a commitment and returns its leaf index.
	pub fn append(&mut self, cm: &[u8]) -> Res<u32> {
		self.0
			.try_append(&digest(cm, "cm")?)
			.map_err(|_| JsError::new("tree: full"))
	}

	pub fn root(&self) -> Vec<u8> {
		digest_to_bytes(&self.0.root()).to_vec()
	}

	pub fn size(&self) -> u64 {
		self.0.size()
	}

	/// The witness of the leaf just appended.
	pub fn witness(&self, leaf: u32) -> Res<Witness> {
		tree::Witness::try_new(&self.0, leaf)
			.map(Witness)
			.map_err(|_| JsError::new("tree: leaf is not the last appended"))
	}
}

impl Default for Tree {
	fn default() -> Self {
		Self::new()
	}
}

/// One leaf's authentication path, fed every later commitment.
#[wasm_bindgen]
pub struct Witness(tree::Witness);

#[wasm_bindgen]
impl Witness {
	pub fn append(&mut self, cm: &[u8]) -> Res<()> {
		self.0
			.try_append(&digest(cm, "cm")?)
			.map_err(|_| JsError::new("tree: full"))
	}

	/// 32 siblings of 32 bytes, from the leaf up.
	pub fn path(&self) -> Vec<u8> {
		self.0.path().iter().flat_map(digest_to_bytes).collect()
	}

	pub fn root(&self) -> Vec<u8> {
		digest_to_bytes(&self.0.root()).to_vec()
	}

	pub fn position(&self) -> u32 {
		self.0.position()
	}

	pub fn size(&self) -> u64 {
		self.0.size()
	}

	#[wasm_bindgen(js_name = toBytes)]
	pub fn to_bytes(&self) -> Vec<u8> {
		self.0.to_bytes()
	}

	#[wasm_bindgen(js_name = fromBytes)]
	pub fn from_bytes(b: &[u8]) -> Res<Witness> {
		tree::Witness::from_bytes(b)
			.map(Self)
			.map_err(|_| JsError::new("witness: bad encoding"))
	}
}

fn ct_hash(ct: &[u8]) -> Res<[u8; 32]> {
	let _: [u8; CT_LEN] = arr(ct, "ct")?;
	Ok(Sha256::digest(ct).into())
}

/// D = SHA-256 of the 196-byte binding message (SPEC f).
#[wasm_bindgen(js_name = bindingDigest)]
pub fn binding_digest(
	op: u8,
	pool_id: &[u8],
	recipient: &[u8],
	relayer: &[u8],
	expiry_ms: i64,
	ct0: &[u8],
	ct1: &[u8],
) -> Res<Vec<u8>> {
	let m = abi::binding_message(
		op,
		&arr(pool_id, "poolId")?,
		&arr(recipient, "recipient")?,
		&arr(relayer, "relayer")?,
		expiry_ms,
		&ct_hash(ct0)?,
		&ct_hash(ct1)?,
	);
	Ok(Sha256::digest(m).to_vec())
}

/// The 64 public values as 256 bytes (u32 LE each).
#[wasm_bindgen(js_name = publicValues)]
#[allow(clippy::too_many_arguments)]
pub fn public_values(
	root: &[u8],
	nf0: &[u8],
	nf1: &[u8],
	cm0: &[u8],
	cm1: &[u8],
	amount: u64,
	fee: u64,
	d: &[u8],
) -> Res<Vec<u8>> {
	let pv = abi::public_values(
		&digest(root, "root")?,
		&digest(nf0, "nf0")?,
		&digest(nf1, "nf1")?,
		&digest(cm0, "cm0")?,
		&digest(cm1, "cm1")?,
		amount,
		fee,
		&arr(d, "d")?,
	);
	Ok(abi::pv_to_bytes(&pv).to_vec())
}

fn spend_fields(f: &JsValue) -> Res<SpendFields> {
	let op = u8::try_from(get_u64(f, "op")?).map_err(|_| JsError::new("op: out of range"))?;
	let addr = |k: &str| -> Res<Address> { arr(&get_bytes(f, k)?, k) };
	Ok(SpendFields {
		op,
		root: digest(&get_bytes(f, "root")?, "root")?,
		nf0: digest(&get_bytes(f, "nf0")?, "nf0")?,
		nf1: digest(&get_bytes(f, "nf1")?, "nf1")?,
		cm0: digest(&get_bytes(f, "cm0")?, "cm0")?,
		cm1: digest(&get_bytes(f, "cm1")?, "cm1")?,
		amount: get_u64(f, "amount")?,
		fee: get_u64(f, "fee")?,
		recipient: addr("recipient")?,
		relayer: addr("relayer")?,
		expiry_ms: get_i64(f, "expiryMs")?,
	})
}

/// `fields` = `{ op, root, nf0, nf1, cm0, cm1, amount, fee, recipient, relayer, expiryMs }`.
#[wasm_bindgen(js_name = spendInstruction)]
pub fn spend_instruction(fields: JsValue, ct0: &[u8], ct1: &[u8], proof: &[u8]) -> Res<Vec<u8>> {
	let f = spend_fields(&fields)?;
	f.check_rules()
		.map_err(|e| JsError::new(&format!("spend: {e:?}")))?;
	if proof.is_empty() || proof.len() > abi::PROOF_HARD_CAP {
		return Err(JsError::new("spend: proof length out of range"));
	}
	Ok(abi::spend_instruction(&f, &arr(ct0, "ct0")?, &arr(ct1, "ct1")?, proof))
}

/// The fields of a spend instruction, plus `ct0`, `ct1` and `proof`.
#[wasm_bindgen(js_name = spendParse)]
pub fn spend_parse(data: &[u8]) -> Res<Object> {
	let s = abi::Spend::parse(data).map_err(|e| JsError::new(&format!("spend: {e:?}")))?;
	let f = &s.fields;
	object(&[
		("op", JsValue::from(f.op)),
		("root", bytes(&digest_to_bytes(&f.root))),
		("nf0", bytes(&digest_to_bytes(&f.nf0))),
		("nf1", bytes(&digest_to_bytes(&f.nf1))),
		("cm0", bytes(&digest_to_bytes(&f.cm0))),
		("cm1", bytes(&digest_to_bytes(&f.cm1))),
		("amount", JsValue::from(f.amount)),
		("fee", JsValue::from(f.fee)),
		("recipient", bytes(&f.recipient)),
		("relayer", bytes(&f.relayer)),
		("expiryMs", JsValue::from(f.expiry_ms)),
		("ct0", bytes(s.ct0)),
		("ct1", bytes(s.ct1)),
		("proof", bytes(s.proof)),
	])
}

/// The 256 public-value bytes a spend instruction must prove, given the pool's id.
#[wasm_bindgen(js_name = spendPublicValues)]
pub fn spend_public_values(data: &[u8], pool_id: &[u8]) -> Res<Vec<u8>> {
	let s = abi::Spend::parse(data).map_err(|e| JsError::new(&format!("spend: {e:?}")))?;
	let f = &s.fields;
	let m = abi::binding_message(
		f.op,
		&arr(pool_id, "poolId")?,
		&f.recipient,
		&f.relayer,
		f.expiry_ms,
		&Sha256::digest(s.ct0).into(),
		&Sha256::digest(s.ct1).into(),
	);
	let d: [u8; 32] = Sha256::digest(m).into();
	let pv: [u8; PV_BYTES] = abi::pv_to_bytes(&f.public_values(&d));
	Ok(pv.to_vec())
}

#[wasm_bindgen(js_name = depositInstruction)]
pub fn deposit_instruction(inner: &[u8], ct: &[u8]) -> Res<Vec<u8>> {
	Ok(abi::deposit_instruction(&digest(inner, "inner")?, &arr(ct, "ct")?))
}

#[wasm_bindgen(js_name = plaintextLength)]
pub fn plaintext_length() -> usize {
	PLAINTEXT_LEN
}

fn get_pair(o: &JsValue, key: &str) -> Res<[JsValue; 2]> {
	let v = get(o, key)?;
	if !Array::is_array(&v) {
		return Err(JsError::new(&format!("{key}: expected an array")));
	}
	let a = Array::from(&v);
	if a.length() != 2 {
		return Err(JsError::new(&format!("{key}: expected 2 entries")));
	}
	Ok([a.get(0), a.get(1)])
}

fn get_digest(o: &JsValue, key: &str) -> Res<Digest> {
	digest(&get_bytes(o, key)?, key)
}

/// `{ inputs: [{ value, ask, nk, rseed, position, path }] x 2, outputs: [{ value, ownerTag, rseed }] x 2, amount,
/// fee, d, root }`: values as bigint, digests and seeds as 32 bytes, `path` as the 1,024 bytes of `Witness.path()`.
fn spend_witness(w: &JsValue) -> Res<SpendWitness> {
	let input = |i: &JsValue| -> Res<InputWitness> {
		let path = get_bytes(i, "path")?;
		if path.len() != 32 * abi::DEPTH {
			return Err(JsError::new("path: expected 1024 bytes"));
		}
		let mut nodes = [[0u32; 8]; abi::DEPTH];
		for (node, b) in nodes.iter_mut().zip(path.chunks_exact(32)) {
			*node = digest(b, "path")?;
		}
		let position = u32::try_from(get_u64(i, "position")?).map_err(|_| JsError::new("position: out of range"))?;
		Ok(InputWitness {
			value: get_u64(i, "value")?,
			ask: get_digest(i, "ask")?,
			nk: get_digest(i, "nk")?,
			rseed: arr(&get_bytes(i, "rseed")?, "rseed")?,
			position,
			path: nodes,
		})
	};
	let output = |o: &JsValue| -> Res<OutputWitness> {
		Ok(OutputWitness {
			value: get_u64(o, "value")?,
			owner_tag: get_digest(o, "ownerTag")?,
			rseed: arr(&get_bytes(o, "rseed")?, "rseed")?,
		})
	};
	let [i0, i1] = get_pair(w, "inputs")?;
	let [o0, o1] = get_pair(w, "outputs")?;
	Ok(SpendWitness {
		inputs: [input(&i0)?, input(&i1)?],
		outputs: [output(&o0)?, output(&o1)?],
		amount: get_u64(w, "amount")?,
		fee: get_u64(w, "fee")?,
		d: arr(&get_bytes(w, "d")?, "d")?,
		root: get_digest(w, "root")?,
	})
}

/// Proves a spend (SPEC f); `rngSeed` and `mmcsSeed` are 32 fresh random bytes each, from
/// `crypto.getRandomValues`. Returns the proof; throws if the witness is invalid.
#[wasm_bindgen(js_name = proveSpend)]
pub fn prove_spend(witness: JsValue, rng_seed: &[u8], mmcs_seed: &[u8]) -> Res<Vec<u8>> {
	let w = spend_witness(&witness)?;
	let (proof, _) = keetanetwork_shielded_prover::prove_spend(&w, arr(rng_seed, "rngSeed")?, arr(mmcs_seed, "mmcsSeed")?)
		.map_err(|e| JsError::new(&format!("prove: {e}")))?;
	Ok(proof)
}

/// The 256 public-value bytes a witness proves (its root, nullifiers, commitments, amount, fee and D).
#[wasm_bindgen(js_name = witnessPublicValues)]
pub fn witness_public_values(witness: JsValue) -> Res<Vec<u8>> {
	let w = spend_witness(&witness)?;
	let pv = keetanetwork_shielded_prover::public_values(&w).map_err(|e| JsError::new(&format!("witness: {e}")))?;
	Ok(abi::pv_to_bytes(&pv).to_vec())
}

/// Whether `proof` proves the 256 public-value bytes `pv`.
#[wasm_bindgen(js_name = verifySpend)]
pub fn verify_spend(pv: &[u8], proof: &[u8]) -> bool {
	pv.len() == PV_BYTES && keetanetwork_shielded_prover::check(&[pv, proof].concat()).is_ok()
}
