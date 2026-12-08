//! Event attributes, one event per call, keys in SPEC i order. Hashes are 64 hex chars, addresses 68,
//! ciphertexts standard base64 with padding, numbers decimal.

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use super::{Address, CT_LEN, OP_WITHDRAW, SpendFields};
use crate::Digest;
use crate::encode::digest_to_bytes;
use crate::text::{base64, hex};

pub type Attributes = Vec<(&'static str, String)>;

fn dg(d: &Digest) -> String {
	hex(&digest_to_bytes(d))
}

#[allow(clippy::too_many_arguments)]
pub fn init(
	token: &Address,
	verifier: &Address,
	network_id: u64,
	salt: &[u8; 32],
	unit_exp: u8,
	pool_id: &[u8; 32],
	root: &Digest,
) -> Attributes {
	vec![
		("event", "init".into()),
		("version", "1".into()),
		("token", hex(token)),
		("verifier", hex(verifier)),
		("network", network_id.to_string()),
		("salt", hex(salt)),
		("unit_exp", unit_exp.to_string()),
		("pool_id", hex(pool_id)),
		("root", dg(root)),
	]
}

/// `amount` in pool units.
pub fn deposit(leaf: u64, cm: &Digest, ct: &[u8; CT_LEN], amount: u64, root: &Digest) -> Attributes {
	vec![
		("event", "deposit".into()),
		("leaf", leaf.to_string()),
		("cm", dg(cm)),
		("ct", base64(ct)),
		("amount", amount.to_string()),
		("root", dg(root)),
	]
}

/// `transfer` or `withdraw`; `leaf` is the index of cm0.
pub fn spend(f: &SpendFields, leaf: u64, ct0: &[u8; CT_LEN], ct1: &[u8; CT_LEN], root: &Digest) -> Attributes {
	let mut a = vec![
		(
			"event",
			if f.op == OP_WITHDRAW {
				"withdraw"
			} else {
				"transfer"
			}
			.into(),
		),
		("anchor", dg(&f.root)),
		("nf0", dg(&f.nf0)),
		("nf1", dg(&f.nf1)),
		("leaf", leaf.to_string()),
		("cm0", dg(&f.cm0)),
		("cm1", dg(&f.cm1)),
		("ct0", base64(ct0)),
		("ct1", base64(ct1)),
		("fee", f.fee.to_string()),
		("relayer", hex(&f.relayer)),
		("expiry", f.expiry_ms.to_string()),
		("root", dg(root)),
	];
	if f.op == OP_WITHDRAW {
		a.push(("recipient", hex(&f.recipient)));
		a.push(("amount", f.amount.to_string()));
	}
	a
}

pub fn deposits(open: bool) -> Attributes {
	vec![
		("event", "deposits".into()),
		(
			"open",
			if open {
				"1"
			} else {
				"0"
			}
			.into(),
		),
	]
}
