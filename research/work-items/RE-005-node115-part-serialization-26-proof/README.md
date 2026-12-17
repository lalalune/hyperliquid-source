# RE-005 #3907 · ABCI signature map compaction in bincode-fork

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf` plus the two Rust file
hashes in [offline.log](offline.log). Boat pinned this checkout during a
mirror refresh after missing Git parents prevented automatic synchronization.
The assigned crate had no tree diff against local origin/main
`b7afab26968638c5f50e58fd5f8796fe725a398a`. Its byte catalogue contained
no 2318520, 2ce1dc0, 59d5ea0 or 4eff5f0 address strings.

## Question and observations

Which complete signature survives repeated 20-byte keys in GreetingHash tag 1?
The earlier RE-005 bincode-fork-codec/abci-stream packet left normalization
open. RE-012-node115-gossip-map-quorum describes the downstream ordering.
Here the comparison uses the actual crate's optimized Rust object and the
captured ELF directly. All addresses are ELF VAs in hex.

* 2ce1e0c calls the u32 reader 2cd79c0. The tag-one branch at 2ce1e33
  reaches 2ce1f2a → 27392f0. The first vector goes through 232c5f0 then
  2dafd30. The second wrapper 2dd25f0 reads through 232be90.
* Both wrappers dispatch lengths 2 through 20 to 26c75f0 (memcmp of
  20 bytes, negative result shifts rows), then use separate long-sort
  slots 64e8640 and 64e8668 for lengths above 20. The two compaction
  calls 2dafd5e and 2dd265a precede the respective comparisons to 64.
* FDE cff2b8 covers **[2318520,2318713)**. The first equality test
  combines 16 and 4 bytes at stride 96. The equal path swaps all six
  16-byte chunks. Later unequal rows advance the retained count at
  2318646, equal rows replace the previous retained row. 231870e
  writes the shortened length. The verifier checks the CIE encodings,
  six FDE ranges, selected caller edges and the leaf's 109 reachable
  instructions including two returns. Only padding is unreachable.
* Registration candidate for serialization is this single leaf,
  `bincode_fork::abci::compact_signatures`, **499/499 raw bytes**,
  SHA-256 `7690004ec3973651bad282a91b1ea9a65a7cce82fd65bd8ac7c7fa0c8ca19b15`.
  No masks, relocations, calls, external data or vtable references in
  the compared body. An exploratory standalone default-unwind build
  had the same length but 236 differing bytes, including different
  block order. The crate's existing release profile uses panic abort,
  opt-level 3 and one codegen unit.

## Interpretation and limits

Stable ascending ordering followed by swapping the later duplicate into
the kept slot retains the last complete signature independently per side.
`GreetingHash::normalize_maps` applies this after successful decoding.
The wire view still preserves duplicates and ordering until requested.
The target processes the left vector before reading the right one.
This projection omits intermediate allocation, storage selection and
cleanup timing. No identity claim for the callers, sorts, native container,
unwind records or whole node. Next compare the storage transition in
2dafd30. No captured execution, gate or registry changes.

## Offline replay

From the repository root with work/ available, run

```sh
make doctor
make verify
CARGO_TARGET_DIR=$PWD/work/target26 cargo +1.95.0 test --offline --locked -j2 --manifest-path src/bincode-fork/Cargo.toml
rustfmt +1.95.0 --edition 2024 --check src/bincode-fork/{src/abci,tests/abci_map_normalization}.rs
p=research/work-items/RE-005-node115-part-serialization-26-proof
python3 "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[before.log](before.log) records the missing method on base with the new
test alone (`--test abci_map_normalization`, before rustfmt).
[checks.log](checks.log) includes the initial repository verification
and 103 passing debug tests. [offline.log](offline.log) records the
release build, raw comparison, JE→JNE mutation and two passing release
tests. Both sides use keys differing only in the last byte. Inputs
include 20/21 rows, 64/65 survivors, multiple duplicate runs and an
invalid 0xff integer marker in the final duplicate. The verifier builds
offline with the locked path dependencies and two jobs. The existing
de.rs BlockSignature and abci.rs row type provide the real element layout.
No new dependencies.
