//! The proof system descriptor and its SHA-256, CONFIG_HASH (SPEC a).

/// Main trace width of `keeta-spend-v1`. Provisional until the CIRCUIT track fixes the AIR.
pub const AIR_WIDTH: u32 = 220;
/// log2 of the trace height with hiding. Provisional until the CIRCUIT track fixes the AIR.
pub const DEGREE_BITS: u32 = 8;

pub const DESCRIPTOR: &str = "KEETA-SHIELDED-STARK-v1
plonky3=0d803737b681774186cd283b1fd2d8e493655c82
field=koalabear:2130706433
ext=5:x^5+x^2-1
pcs=hiding-fri:random_codewords=5:salt_elems=5
fri=log_blowup=10:max_log_arity=3:log_final_poly_len=6:num_queries=13:query_pow=0:commit_pow=0:batch_pow=0:cap_height=0
hash=sha256
transcript=serializing32:hash-challenger:sha256:init=config-hash
air=keeta-spend-v1:width=220:degree_bits=8:public_values=64
poseidon2=koalabear:w16:rf8:rp20:sbox3:plonky3-default
";

/// SHA-256(DESCRIPTOR); a test keeps the two in step.
pub const CONFIG_HASH: [u8; 32] =
	crate::encode::hex32("536d4092464a99ffc9de5a80d2255a23bd5a598a496b6964781de7596f4c0439");

#[cfg(test)]
mod tests {
	use super::*;
	use alloc::format;
	use sha2::{Digest, Sha256};

	#[test]
	fn config_hash_is_the_descriptor_hash() {
		let h: [u8; 32] = Sha256::digest(DESCRIPTOR.as_bytes()).into();
		assert_eq!(h, CONFIG_HASH, "update CONFIG_HASH to {}", crate::text::hex(&h));
		assert!(DESCRIPTOR.contains(&format!("width={AIR_WIDTH}:degree_bits={DEGREE_BITS}:")));
		assert!(DESCRIPTOR.is_ascii() && DESCRIPTOR.ends_with("plonky3-default\n"));
	}
}
