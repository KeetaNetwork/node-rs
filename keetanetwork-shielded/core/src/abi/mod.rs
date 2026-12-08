//! Pool ABI v1 (SPEC f, g, i): ids, layouts, binding message, public values, instructions, state and events.
//! Free of Poseidon2 and SHA-256 so the pool contract can use it with host functions.

use alloc::vec::Vec;

use crate::Digest;
use crate::encode::{digest_from_slice, digest_to_bytes, hex32, limbs_u64, sha_to_felts};

pub mod events;
pub mod state;
mod zero;

pub use zero::ZERO;

pub const VERSION: u8 = 1;
pub const DEPTH: usize = 32;
pub const RING: usize = 128;
pub const ADDRESS_LEN: usize = 34;
pub const CT_LEN: usize = 1401;
pub const ENC_LEN: usize = 1088;
pub const PV_LEN: usize = 64;
pub const PV_BYTES: usize = 256;
pub const MAX_UNIT_EXP: u8 = 18;

pub type Address = [u8; ADDRESS_LEN];
pub const ZERO_ADDRESS: Address = [0; ADDRESS_LEN];

/// SHA-256("keeta-shielded-pool/v1/config").
pub const CONFIG_ID: [u8; 32] = hex32("32917eefba7be65b40d20b8680822f374ba2ad87c9d5be4e394bf7999aaac7c3");
/// SHA-256("keeta-shielded-pool/v1/tree").
pub const TREE_ID: [u8; 32] = hex32("881e07afc02c6cfdbe81b501f902686451d6b2a902e5a6d28cfec75dd642277c");
/// SHA-256("keeta-shielded-pool/v1/verifier"): a spend's fifth account, the verifier's (read-only, always empty),
/// so the sequencer puts the verifier's chain in the staple the pool invokes it from.
pub const VERIFIER_ACCOUNT_ID: [u8; 32] = hex32("6bf6f67acef317093a0040ce88f902fc3c2a59f18ff5164e4c73fe877aed765a");

pub const OP_INIT: u8 = 0x00;
pub const OP_DEPOSIT: u8 = 0x01;
pub const OP_TRANSFER: u8 = 0x02;
pub const OP_WITHDRAW: u8 = 0x03;
pub const OP_SET_DEPOSITS: u8 = 0x04;

pub const INIT_LEN: usize = 110;
pub const DEPOSIT_LEN: usize = 1434;
pub const SET_DEPOSITS_LEN: usize = 2;
pub const SPEND_HEADER_LEN: usize = 3055;
pub const MAX_PROOF_LEN: usize = 65_536 - SPEND_HEADER_LEN;
/// Proof bytes the 64 KiB call data leaves (SPEC g hard cap).
pub const PROOF_HARD_CAP: usize = 62_481;

pub mod spend_offset {
	pub const ROOT: usize = 1;
	pub const NF0: usize = 33;
	pub const NF1: usize = 65;
	pub const CM0: usize = 97;
	pub const CM1: usize = 129;
	pub const AMOUNT: usize = 161;
	pub const FEE: usize = 169;
	pub const RECIPIENT: usize = 177;
	pub const RELAYER: usize = 211;
	pub const EXPIRY: usize = 245;
	pub const CT0: usize = 253;
	pub const CT1: usize = 1654;
	pub const PROOF: usize = 3055;
}

pub const POOL_ID_LABEL: &[u8] = b"KEETA-SHIELDED-v1/pool";
pub const POOL_ID_PREIMAGE_LEN: usize = 22 + 8 + ADDRESS_LEN + 32;
pub const SPEND_LABEL: &[u8] = b"KEETA-SHIELDED-v1/spend";
pub const BINDING_LEN: usize = 196;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiError {
	BadInstruction,
	UnknownOperation,
	NonCanonical,
	BadFields,
}

/// `"KEETA-SHIELDED-v1/pool" || network_id u64 LE || pool 34 || salt 32`; pool_id is its SHA-256.
pub fn pool_id_preimage(network_id: u64, pool: &Address, salt: &[u8; 32]) -> [u8; POOL_ID_PREIMAGE_LEN] {
	let mut m = [0u8; POOL_ID_PREIMAGE_LEN];
	m[..22].copy_from_slice(POOL_ID_LABEL);
	m[22..30].copy_from_slice(&network_id.to_le_bytes());
	m[30..64].copy_from_slice(pool);
	m[64..].copy_from_slice(salt);
	m
}

/// The 196 bytes whose SHA-256 is D (SPEC f).
pub fn binding_message(
	op: u8,
	pool_id: &[u8; 32],
	recipient: &Address,
	relayer: &Address,
	expiry_ms: i64,
	ct0_sha256: &[u8; 32],
	ct1_sha256: &[u8; 32],
) -> [u8; BINDING_LEN] {
	let mut m = [0u8; BINDING_LEN];
	m[..23].copy_from_slice(SPEND_LABEL);
	m[23] = op;
	m[24..56].copy_from_slice(pool_id);
	m[56..90].copy_from_slice(recipient);
	m[90..124].copy_from_slice(relayer);
	m[124..132].copy_from_slice(&expiry_ms.to_le_bytes());
	m[132..164].copy_from_slice(ct0_sha256);
	m[164..].copy_from_slice(ct1_sha256);
	m
}

/// The 64 public values of `keeta-spend-v1` (SPEC f).
#[allow(clippy::too_many_arguments)]
pub fn public_values(
	root: &Digest,
	nf0: &Digest,
	nf1: &Digest,
	cm0: &Digest,
	cm1: &Digest,
	amount: u64,
	fee: u64,
	d: &[u8; 32],
) -> [u32; PV_LEN] {
	let mut pv = [0u32; PV_LEN];
	pv[0..8].copy_from_slice(root);
	pv[8..16].copy_from_slice(nf0);
	pv[16..24].copy_from_slice(nf1);
	pv[24..32].copy_from_slice(cm0);
	pv[32..40].copy_from_slice(cm1);
	pv[40..44].copy_from_slice(&limbs_u64(amount));
	pv[44..48].copy_from_slice(&limbs_u64(fee));
	pv[48..64].copy_from_slice(&sha_to_felts(d));
	pv
}

pub fn pv_to_bytes(pv: &[u32; PV_LEN]) -> [u8; PV_BYTES] {
	let mut b = [0u8; PV_BYTES];
	crate::encode::felts_to_bytes(pv, &mut b);
	b
}

pub fn pv_from_bytes(b: &[u8]) -> Option<[u32; PV_LEN]> {
	if b.len() != PV_BYTES {
		return None;
	}
	let mut pv = [0u32; PV_LEN];
	for (i, x) in pv.iter_mut().enumerate() {
		*x = crate::encode::felt_from_bytes(&b[4 * i..4 * i + 4])?;
	}
	Some(pv)
}

// ---------------------------------------------------------------- instructions

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Init {
	pub token: Address,
	pub verifier: Address,
	pub network_id: u64,
	pub salt: [u8; 32],
	pub unit_exp: u8,
}

impl Init {
	pub fn to_bytes(&self) -> [u8; INIT_LEN] {
		let mut b = [0u8; INIT_LEN];
		b[0] = OP_INIT;
		b[1..35].copy_from_slice(&self.token);
		b[35..69].copy_from_slice(&self.verifier);
		b[69..77].copy_from_slice(&self.network_id.to_le_bytes());
		b[77..109].copy_from_slice(&self.salt);
		b[109] = self.unit_exp;
		b
	}

	pub fn parse(b: &[u8]) -> Result<Self, AbiError> {
		if b.len() != INIT_LEN || b[0] != OP_INIT {
			return Err(AbiError::BadInstruction);
		}
		Ok(Self {
			token: b[1..35].try_into().map_err(|_| AbiError::BadInstruction)?,
			verifier: b[35..69].try_into().map_err(|_| AbiError::BadInstruction)?,
			network_id: u64::from_le_bytes(b[69..77].try_into().map_err(|_| AbiError::BadInstruction)?),
			salt: b[77..109]
				.try_into()
				.map_err(|_| AbiError::BadInstruction)?,
			unit_exp: b[109],
		})
	}
}

pub struct Deposit<'a> {
	pub inner: Digest,
	pub ct: &'a [u8; CT_LEN],
}

pub fn deposit_instruction(inner: &Digest, ct: &[u8; CT_LEN]) -> Vec<u8> {
	let mut b = Vec::with_capacity(DEPOSIT_LEN);
	b.push(OP_DEPOSIT);
	b.extend_from_slice(&digest_to_bytes(inner));
	b.extend_from_slice(ct);
	b
}

impl<'a> Deposit<'a> {
	pub fn parse(b: &'a [u8]) -> Result<Self, AbiError> {
		if b.len() != DEPOSIT_LEN || b[0] != OP_DEPOSIT {
			return Err(AbiError::BadInstruction);
		}
		let inner = digest_from_slice(&b[1..33]).ok_or(AbiError::NonCanonical)?;
		let ct = b[33..].try_into().map_err(|_| AbiError::BadInstruction)?;
		Ok(Self { inner, ct })
	}
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpendFields {
	pub op: u8,
	pub root: Digest,
	pub nf0: Digest,
	pub nf1: Digest,
	pub cm0: Digest,
	pub cm1: Digest,
	pub amount: u64,
	pub fee: u64,
	pub recipient: Address,
	pub relayer: Address,
	pub expiry_ms: i64,
}

impl SpendFields {
	/// The transfer/withdraw field rules of SPEC i: transfer has amount 0 and a zero recipient, withdraw a
	/// non-zero amount and recipient, and a fee needs a relayer.
	pub fn check_rules(&self) -> Result<(), AbiError> {
		let ok = match self.op {
			OP_TRANSFER => self.amount == 0 && self.recipient == ZERO_ADDRESS,
			OP_WITHDRAW => self.amount > 0 && self.recipient != ZERO_ADDRESS,
			_ => return Err(AbiError::UnknownOperation),
		};
		if ok {
			Ok(())
		} else {
			Err(AbiError::BadFields)
		}
	}

	pub fn public_values(&self, d: &[u8; 32]) -> [u32; PV_LEN] {
		public_values(&self.root, &self.nf0, &self.nf1, &self.cm0, &self.cm1, self.amount, self.fee, d)
	}
}

pub struct Spend<'a> {
	pub fields: SpendFields,
	pub ct0: &'a [u8; CT_LEN],
	pub ct1: &'a [u8; CT_LEN],
	pub proof: &'a [u8],
}

pub fn spend_instruction(f: &SpendFields, ct0: &[u8; CT_LEN], ct1: &[u8; CT_LEN], proof: &[u8]) -> Vec<u8> {
	let mut b = Vec::with_capacity(SPEND_HEADER_LEN + proof.len());
	b.push(f.op);
	for d in [&f.root, &f.nf0, &f.nf1, &f.cm0, &f.cm1] {
		b.extend_from_slice(&digest_to_bytes(d));
	}
	b.extend_from_slice(&f.amount.to_le_bytes());
	b.extend_from_slice(&f.fee.to_le_bytes());
	b.extend_from_slice(&f.recipient);
	b.extend_from_slice(&f.relayer);
	b.extend_from_slice(&f.expiry_ms.to_le_bytes());
	b.extend_from_slice(ct0);
	b.extend_from_slice(ct1);
	b.extend_from_slice(proof);
	b
}

impl<'a> Spend<'a> {
	/// Layout and canonical elements only; the field rules are `SpendFields::check_rules`.
	pub fn parse(b: &'a [u8]) -> Result<Self, AbiError> {
		use spend_offset as o;
		if b.len() <= SPEND_HEADER_LEN || b.len() > SPEND_HEADER_LEN + PROOF_HARD_CAP {
			return Err(AbiError::BadInstruction);
		}
		let op = b[0];
		if op != OP_TRANSFER && op != OP_WITHDRAW {
			return Err(AbiError::UnknownOperation);
		}
		let dg = |at: usize| digest_from_slice(&b[at..at + 32]).ok_or(AbiError::NonCanonical);
		let bad = |_| AbiError::BadInstruction;
		let fields = SpendFields {
			op,
			root: dg(o::ROOT)?,
			nf0: dg(o::NF0)?,
			nf1: dg(o::NF1)?,
			cm0: dg(o::CM0)?,
			cm1: dg(o::CM1)?,
			amount: u64::from_le_bytes(b[o::AMOUNT..o::AMOUNT + 8].try_into().map_err(bad)?),
			fee: u64::from_le_bytes(b[o::FEE..o::FEE + 8].try_into().map_err(bad)?),
			recipient: b[o::RECIPIENT..o::RECIPIENT + 34].try_into().map_err(bad)?,
			relayer: b[o::RELAYER..o::RELAYER + 34].try_into().map_err(bad)?,
			expiry_ms: i64::from_le_bytes(b[o::EXPIRY..o::EXPIRY + 8].try_into().map_err(bad)?),
		};
		Ok(Self {
			fields,
			ct0: b[o::CT0..o::CT1].try_into().map_err(bad)?,
			ct1: b[o::CT1..o::PROOF].try_into().map_err(bad)?,
			proof: &b[o::PROOF..],
		})
	}
}

pub fn set_deposits_instruction(open: bool) -> [u8; SET_DEPOSITS_LEN] {
	[OP_SET_DEPOSITS, u8::from(open)]
}

pub fn parse_set_deposits(b: &[u8]) -> Result<bool, AbiError> {
	match b {
		[OP_SET_DEPOSITS, 0] => Ok(false),
		[OP_SET_DEPOSITS, 1] => Ok(true),
		_ => Err(AbiError::BadInstruction),
	}
}

/// The pool's own accounts of an op: (id, writable) in order. A transfer or withdraw lists one more after them:
/// the verifier's `VERIFIER_ACCOUNT_ID`, read-only.
pub fn accounts(op: u8, nf0: Option<&Digest>, nf1: Option<&Digest>) -> Option<Vec<([u8; 32], bool)>> {
	Some(match op {
		OP_INIT => alloc::vec![(CONFIG_ID, true), (TREE_ID, true)],
		OP_DEPOSIT => alloc::vec![(CONFIG_ID, false), (TREE_ID, true)],
		OP_TRANSFER | OP_WITHDRAW => alloc::vec![
			(CONFIG_ID, false),
			(TREE_ID, true),
			(digest_to_bytes(nf0?), true),
			(digest_to_bytes(nf1?), true)
		],
		OP_SET_DEPOSITS => alloc::vec![(CONFIG_ID, true)],
		_ => return None,
	})
}

// ---------------------------------------------------------------- tree algorithm

/// The siblings for appending leaf `index`: frontier[k] where bit k of index is 1, else ZERO[k].
/// With these, `keeta_poseidon2_merkle(leaf || siblings, index, 32)` returns every node of the append.
pub fn append_siblings(frontier: &[Digest; DEPTH], index: u32) -> [Digest; DEPTH] {
	core::array::from_fn(|k| {
		if (index >> k) & 1 == 1 {
			frontier[k]
		} else {
			ZERO[k]
		}
	})
}

/// Stores node[k] in frontier[k] where bit k of index is 0 (nodes = node[0..=32] of the append).
pub fn update_frontier(frontier: &mut [Digest; DEPTH], index: u32, nodes: &[Digest; DEPTH + 1]) {
	for (k, f) in frontier.iter_mut().enumerate() {
		if (index >> k) & 1 == 0 {
			*f = nodes[k];
		}
	}
}

/// Appends `leaf` at `index` with compression `c`; returns node[0..=32] (node[32] is the new root).
pub fn frontier_append(
	frontier: &mut [Digest; DEPTH],
	index: u32,
	leaf: &Digest,
	mut c: impl FnMut(&Digest, &Digest) -> Digest,
) -> [Digest; DEPTH + 1] {
	let sib = append_siblings(frontier, index);
	let mut nodes = [[0u32; 8]; DEPTH + 1];
	nodes[0] = *leaf;
	for k in 0..DEPTH {
		nodes[k + 1] = if (index >> k) & 1 == 1 {
			c(&sib[k], &nodes[k])
		} else {
			c(&nodes[k], &sib[k])
		};
	}
	update_frontier(frontier, index, &nodes);
	nodes
}

/// The root after `n` leaves, from the frontier alone.
pub fn frontier_root(frontier: &[Digest; DEPTH], n: u64, mut c: impl FnMut(&Digest, &Digest) -> Digest) -> Digest {
	let mut node = ZERO[0];
	for k in 0..DEPTH {
		node = if (n >> k) & 1 == 1 {
			c(&frontier[k], &node)
		} else {
			c(&node, &ZERO[k])
		};
	}
	node
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn layouts_add_up() {
		assert_eq!(POOL_ID_LABEL.len(), 22);
		assert_eq!(SPEND_LABEL.len(), 23);
		assert_eq!(23 + 1 + 32 + 34 + 34 + 8 + 32 + 32, BINDING_LEN);
		assert_eq!(spend_offset::CT1 - spend_offset::CT0, CT_LEN);
		assert_eq!(spend_offset::PROOF - spend_offset::CT1, CT_LEN);
		assert_eq!(1 + 32 + CT_LEN, DEPOSIT_LEN);
		assert_eq!(SPEND_HEADER_LEN + PROOF_HARD_CAP, 65_536);
		assert_eq!(MAX_PROOF_LEN, PROOF_HARD_CAP);
	}

	#[test]
	fn spend_instructions_round_trip() {
		let f = SpendFields {
			op: OP_WITHDRAW,
			root: [1; 8],
			nf0: [2; 8],
			nf1: [3; 8],
			cm0: [4; 8],
			cm1: [5; 8],
			amount: 6,
			fee: 7,
			recipient: [8; 34],
			relayer: [9; 34],
			expiry_ms: 10,
		};
		let b = spend_instruction(&f, &[11; CT_LEN], &[12; CT_LEN], &[13; 5]);
		let s = Spend::parse(&b).unwrap();
		assert_eq!(s.fields, f);
		assert_eq!(s.ct0[0], 11);
		assert_eq!(s.ct1[0], 12);
		assert_eq!(s.proof, &[13; 5]);
		assert!(f.check_rules().is_ok());
		assert!(Spend::parse(&b[..SPEND_HEADER_LEN]).is_err());
		let mut bad = b.clone();
		bad[spend_offset::NF0..spend_offset::NF0 + 4].copy_from_slice(&crate::P.to_le_bytes());
		assert_eq!(Spend::parse(&bad).err(), Some(AbiError::NonCanonical));
	}

	#[test]
	fn verifier_account_id_is_its_label_hash() {
		use sha2::Digest;
		let id: [u8; 32] = sha2::Sha256::digest(b"keeta-shielded-pool/v1/verifier").into();
		assert_eq!(id, VERIFIER_ACCOUNT_ID);
	}

	#[test]
	fn init_round_trips() {
		let i = Init { token: [1; 34], verifier: [2; 34], network_id: 0x5445_5354, salt: [3; 32], unit_exp: 9 };
		assert_eq!(Init::parse(&i.to_bytes()), Ok(i));
	}
}
