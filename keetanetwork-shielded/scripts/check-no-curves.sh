#!/bin/sh
# Fails if any shielded crate depends on elliptic-curve code, or if a pool or verifier ELF calls keeta_verify.
# Usage: scripts/check-no-curves.sh [contract.so ...]
set -eu
cd "$(dirname "$0")/.."

pattern='^(k256|p256|p384|ed25519|curve25519|x25519|ristretto|bls12|bn254|ark-ec|pasta|secp|p3-bn254|elliptic-curve|ecdsa|@noble/curves)'
tree=$(cargo tree --workspace --target all -e normal,build --prefix none)
hits=$(printf '%s\n' "$tree" | grep -Ei "$pattern" | sort -u || true)
if [ -n "$hits" ]; then
	echo "check-no-curves: curve crates in the dependency tree:" >&2
	echo "$hits" >&2
	exit 1
fi
echo "check-no-curves: $(printf '%s\n' "$tree" | sort -u | wc -l | tr -d ' ') crates, none curve-based"

contracts=../keetanetwork-contract-engine/tests/contracts
if [ "$#" -eq 0 ]; then
	set -- $(find "$contracts" -path '*/target/*' -name 'keeta_shielded_pool.so' -o -path '*/target/*' -name 'keeta_stark_verifier.so' 2>/dev/null || true)
fi
for elf in "$@"; do
	python3 -I - "$elf" <<'PY'
import struct, sys

def murmur3(name):
	c1, c2, m = 0xcc9e2d51, 0x1b873593, 0xffffffff
	rotl = lambda x, r: ((x << r) | (x >> (32 - r))) & m
	h = 0
	n = len(name) // 4 * 4
	for i in range(0, n, 4):
		k = int.from_bytes(name[i:i + 4], "little")
		h ^= rotl(k * c1 & m, 15) * c2 & m
		h = (rotl(h, 13) * 5 + 0xe6546b64) & m
	k = 0
	for j, b in enumerate(name[n:]):
		k |= b << (8 * j)
	if len(name) > n:
		h ^= rotl(k * c1 & m, 15) * c2 & m
	h ^= len(name)
	h ^= h >> 16
	h = h * 0x85ebca6b & m
	h ^= h >> 13
	h = h * 0xc2b2ae35 & m
	return h ^ (h >> 16)

path = sys.argv[1]
data = open(path, "rb").read()
key = murmur3(b"keeta_verify")
shoff, = struct.unpack_from("<Q", data, 0x28)
shentsize, shnum, shstrndx = struct.unpack_from("<HHH", data, 0x3a)
sections = [struct.unpack_from("<IIQQQQ", data, shoff + i * shentsize) for i in range(shnum)]
strtab = sections[shstrndx]
found = []
for name, kind, flags, addr, off, size in sections:
	label = data[strtab[4] + name:].split(b"\0", 1)[0]
	if not flags & 0x4:
		continue
	for at in range(off, off + size - 7, 8):
		if data[at] == 0x85 and struct.unpack_from("<I", data, at + 4)[0] == key:
			found.append((label.decode(), at))
if b"keeta_verify" in data or found:
	print(f"check-no-curves: {path} calls keeta_verify at {found}", file=sys.stderr)
	sys.exit(1)
print(f"check-no-curves: {path} does not call keeta_verify")
PY
done
