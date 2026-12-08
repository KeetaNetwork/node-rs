# Vendored Plonky3

A subset of [Plonky3](https://github.com/Plonky3/Plonky3) at commit `0d803737b681774186cd283b1fd2d8e493655c82`,
the commit the shielded pool pins (its descriptor names it). Only these crates and their normal dependencies are
here: air, challenger, commit, dft, field, fri, keccak, koala-bear, matrix, maybe-rayon, mds, merkle-tree,
monty-31, poseidon1, poseidon2, poseidon2-air, security, sha256, symmetric, uni-stark, util. No curve crate
(bn254 and the rest are left out).

Each crate's `src/` is the upstream file tree at the commit. The manifests lose their dev-dependencies, benches,
examples and tests, and the workspace manifest lists only these crates. `patches.diff` holds every source change:

1. `air/src/symbolic/fold.rs`, `air/src/symbolic/next_row.rs`: a fixed hasher for the symbolic folding maps,
   because sBPF has no writable statics for foldhash's global seed.
2. `uni-stark`: a `skip-symbolic` feature for the on-chain verifier.
3. `fri`: an `external-lc` feature. `open_inputs` asks the embedder's `p3_fri_external_lc` (given the field types'
   `TypeId`s) for each DEEP linear combination before computing it itself, so an on-chain verifier can use the
   engine's `keeta_koalabear` `EXT_DOT_BASE`. The sum is the same field element either way.

No patch changes a transcript, an encoding or an arithmetic result. Record any new patch here and in
`patches.diff`.
