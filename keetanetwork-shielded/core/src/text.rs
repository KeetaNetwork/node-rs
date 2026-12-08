//! Hex and base64 codecs (strict decoders).

use alloc::string::String;
use alloc::vec::Vec;

const HEX: &[u8; 16] = b"0123456789abcdef";
const B64_STD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

pub fn hex(b: &[u8]) -> String {
	let mut s = String::with_capacity(2 * b.len());
	for x in b {
		s.push(char::from(HEX[usize::from(x >> 4)]));
		s.push(char::from(HEX[usize::from(x & 15)]));
	}
	s
}

/// Lowercase hex only.
pub fn unhex(s: &str) -> Option<Vec<u8>> {
	fn nib(c: u8) -> Option<u8> {
		match c {
			b'0'..=b'9' => Some(c - b'0'),
			b'a'..=b'f' => Some(c - b'a' + 10),
			_ => None,
		}
	}
	let s = s.as_bytes();
	if !s.len().is_multiple_of(2) {
		return None;
	}
	s.chunks(2)
		.map(|c| Some((nib(c[0])? << 4) | nib(c[1])?))
		.collect()
}

fn encode(b: &[u8], alphabet: &[u8; 64], pad: bool) -> String {
	let mut s = String::with_capacity(b.len().div_ceil(3) * 4);
	for c in b.chunks(3) {
		let n =
			(u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
		let chars = c.len() + 1;
		for i in 0..4 {
			if i < chars {
				s.push(char::from(alphabet[((n >> (18 - 6 * i)) & 63) as usize]));
			} else if pad {
				s.push('=');
			}
		}
	}
	s
}

/// Standard alphabet, with padding.
pub fn base64(b: &[u8]) -> String {
	encode(b, B64_STD, true)
}

/// URL-safe alphabet, no padding.
pub fn base64url(b: &[u8]) -> String {
	encode(b, B64_URL, false)
}

fn decode(s: &str, alphabet: &[u8; 64], pad: bool) -> Option<Vec<u8>> {
	let mut s = s.as_bytes();
	if pad {
		if !s.len().is_multiple_of(4) {
			return None;
		}
		let n = s.iter().rev().take_while(|c| **c == b'=').count();
		if n > 2 {
			return None;
		}
		s = &s[..s.len() - n];
	}
	if s.len() % 4 == 1 {
		return None;
	}
	let val = |c: u8| alphabet.iter().position(|a| *a == c).map(|v| v as u32);
	let mut out = Vec::with_capacity(s.len() * 3 / 4);
	for c in s.chunks(4) {
		let mut n = 0u32;
		for (i, x) in c.iter().enumerate() {
			n |= val(*x)? << (18 - 6 * i);
		}
		let bytes = c.len() - 1;
		// Unused low bits of the last character must be zero.
		if n & ((1u32 << (24 - 8 * bytes)) - 1) != 0 {
			return None;
		}
		for i in 0..bytes {
			out.push((n >> (16 - 8 * i)) as u8);
		}
	}
	Some(out)
}

pub fn unbase64(s: &str) -> Option<Vec<u8>> {
	decode(s, B64_STD, true)
}

pub fn unbase64url(s: &str) -> Option<Vec<u8>> {
	decode(s, B64_URL, false)
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn codecs_match_rfc4648() {
		let cases: [(&[u8], &str); 7] = [
			(b"", ""),
			(b"f", "Zg=="),
			(b"fo", "Zm8="),
			(b"foo", "Zm9v"),
			(b"foob", "Zm9vYg=="),
			(b"fooba", "Zm9vYmE="),
			(b"foobar", "Zm9vYmFy"),
		];
		for (raw, enc) in cases {
			assert_eq!(base64(raw), enc);
			assert_eq!(unbase64(enc).unwrap(), raw);
			let url = enc.trim_end_matches('=');
			assert_eq!(base64url(raw), url);
			assert_eq!(unbase64url(url).unwrap(), raw);
		}
		assert_eq!(base64url(&[0xfb, 0xff]), "-_8");
		assert_eq!(hex(&[0, 0xab]), "00ab");
		assert_eq!(unhex("00ab").unwrap(), [0, 0xab]);
	}

	#[test]
	fn decoders_refuse_non_canonical() {
		assert!(unbase64url("Zh").is_none());
		assert!(unbase64url("Zg==").is_none());
		assert!(unbase64url("Z").is_none());
		assert!(unbase64url("Zg+").is_none());
		assert!(unbase64("Zg=").is_none());
		assert!(unbase64("Zh==").is_none());
		assert!(unhex("0A").is_none());
		assert!(unhex("0").is_none());
	}
}
