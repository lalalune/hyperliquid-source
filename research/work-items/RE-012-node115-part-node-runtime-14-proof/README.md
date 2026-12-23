# RE-012 #3927 startup join capacity on Linux x86-64 #115

Worker part-node-runtime-14. Base ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf.
Target artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.

## Question and scope

Does the helper keep the copied directory allocation when a child replaces its bytes?
RE-012-node115-startup-path-join established logical bytes and metadata ordering.
The previous join_path_bytes in src/node115-startup-path-join/src/lib.rs
started a fresh Vec on the absolute arm. The new code copies first and clears
the length. This adds base copying and can retain more memory for short absolute
children. No returned bytes change. The sole dependency is the local
node115-startup-admission crate. NameEntry and admit_named_listing still pass
CStr bytes without the terminator through the join and supplied metadata callback
to admit_listing. tests/join.rs and tests/adversarial_115.rs cover logical joins,
failed entries and callback/filter order. tests/capacity.rs adds 11 cases.

## Observed in the ELF

The catalogue lists the crate and the seed list is empty. verify.py checks the
indexed FDE start/range against raw pcrel fields, hashes each body, decodes all
instructions and checks local jump destinations against instruction boundaries.
offline.log contains selected Capstone Intel disassembly and relocation records.

* In the mapper at 0x150bad0, 0x150bb19 decrements R8 and 0x150bb21 calls
  through 0x64e0b58, R_X86_64_RELATIVE to 0x5c89400.
* R15 starts as the base length. After memcpy at 0x5c89444 the stores at
  0x5c8944a..52 put R15, R13, R15 at frame offsets -64, -56, -48.
  The empty arm stores 0, 1, 0. A leading slash at 0x5c8948f selects the
  zero store to -48 and zeroes R12. R15 and the pointer survive.
  At 0x5c8949f..a4 unsigned R14 <= R15 jumps to the copy at 0x5c894f4,
  otherwise control goes to 0x5c8952b. The return copies the first two
  words and writes the updated length at result+16.
* Both separator (0x5c894c4) and append (0x5c89540) call 0x5c7f850 with
  R8=1. The former adds one to the requested length and the latter supplies
  R12 and R14. The helper adds RSI and RDX with a carry exit, selects the
  greater of that sum and twice the first word, then applies a floor of
  4 + 4*(R9 == 1) after moving R8 to R9. On success 0x5c7f8b0 writes
  the chosen R14 back to the first word.

## Inference and controls

These fields behave as capacity, pointer and length. Successful byte growth
therefore uses max(8, 2*capacity, length+additional). For a ten-byte base,
absolute lengths 1, 10, 11 and 21 yield capacities 10, 10, 20 and 21.
A five-byte base lacking a separator grows to ten on slash insertion.
Four additional bytes fit and five cause a second growth to twenty.
The Rust expectations are hand-derived from those branches. The verifier
changes 0x76 to 0x72 in a private copy at 0x5c894a2 and checks that the
decoded strict comparison fails the equality-edge check independently of hashing.

## Evidence

Change types: non-ui

Test results: From repository root with the #115 index present, run

```sh
p=research/work-items/RE-012-node115-part-node-runtime-14-proof
s=src/node115-startup-path-join
make doctor
python3 "$p/verify.py"
cargo +1.95.0 test --release --offline --locked -j2 --manifest-path "$s/Cargo.toml" --target-dir work/r14build
rustfmt +1.95.0 --edition 2024 --check "$s/tests/capacity.rs" "$s/src/lib.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
make verify
```

Proof of change: On the base with only tests/capacity.rs added, running
`cargo +1.95.0 test --offline --locked -j2 --manifest-path src/node115-startup-path-join/Cargo.toml --target-dir work/r14build --test capacity`
failed for child "/" with capacity 8 instead of 10. Both profiles now pass all seven tests.

Runtime logs: before.log, offline.log (static verifier and debug tests), release.log.
Boat's initial upstream refresh encountered missing LFS object 20c23ae5 for
owners.tsv.gz and left unrelated unstaged changes. The assigned crate and its
dependency's lib.rs and Cargo.toml were clean before this work. No sync repair
or full-suite claim. Static comparison only. No captured execution, proof of
absolute names from native directory enumeration, allocator failure behavior,
address identity, compiler-byte identity, registerable byte window or gate change.
Capacity behavior is checked on the pinned Rust toolchain.
