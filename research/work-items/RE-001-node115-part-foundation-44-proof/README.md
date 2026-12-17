# RE-001 #3906 | Foundation | #115 refill dispatch

Tested base `a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277` plus this packet and
`src/node115-rng-refill/{src,tests}/dispatch.rs`. Linux x86-64 node #115
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static offline analysis only.

## Question and scope

Can Rust reproduce the selected destination and ordered cache loads and
detector calls even if successive words differ? The existing dependency-free
no_std lib.rs implements quarter rounds and four-block scalar refill.
tests/refill.rs checks numerical boundaries and tests/target_emulation.rs
compares output and state to prior vectors. The earlier
RE-001-node115-rng-refill-contract maps the priority order.
RE-001-node115-rng-refill-emulation showed a branch mutation could change the
route without changing any output row. Neither numerical check observes the
callback sequence. The new core-only source module accepts two callbacks.
The integration test includes it by path and the verifier compiles it as an
rlib. The existing public library does not export or invoke it. Its crate root
and manifest are hash-pinned in RE-001-node115-rng-refill-rust.

## Observations

offline.log records the caller at 0x15013e7 through slot 0x64e0980 to
0x5bba800, two additional RELATIVE relocations, six decoded .eh_frame
ranges and selected Capstone instructions. The verifier reads the common
CIE encoding and each FDE directly using offsets checked against
work/index/node-115-fde.tsv. It follows both sides of conditional branches
across cases, stopping at fallback 0x5bba86e or a tail jump to an arm FDE.
All 86 decoded instructions in the two dispatch regions were reached.

Each load tests RAX for zero before testing AX's sign or an EAX mask.
A zero takes a call through 0x64dfa68, then tests the returned word directly.
A failed bit test proceeds to a fresh load except at the last probe.
Bits 15, 14, 10 and 9 select 0x5bbb630, 0x5bbb030, 0x5bb9a60 and 0x5bba120
respectively. Cache and detector are inferred roles. No host feature names
or real publication patterns are assumed.

## Evidence

- Change types: non-ui
- Test results: tests.log records seven tests per profile and Clippy.
  make doctor and make verify passed. Doctor reports incomplete rebuild evidence.
- Proof of change: offline.log records 65,792 route and callback matches.
  Inputs cover all 65,536 stable low words with zero detector replies and
  256 scripts independently combining direct miss, direct hit, detector
  miss and detector hit at four positions. A direct miss uses bit 63 alone.
  At probe k there are 2^k possible callback sequences ending in a hit,
  plus 16 fallback sequences. All 46 destination/sequence pairs occur.
  An initial generator indexed replies by probe and covered only 39 pairs.
  The corrected queue consumes replies only on calls and requires 46 pairs.
  Narrowing the first zero test to EAX changed 28 event sequences alone
  and 36 routes. Inverting the final cached JNE changed 8,207 routes.
  Both corruptions are in memory and decoded again.

Replay from repository root with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and Rust 1.95.0. The verifier models only dispatch-related
TEST flags, branches, loads and normal detector returns. It skips stack and
argument moves after inspection. Only the new Rust probe is executed by
the verifier.

```sh
set -e
p=research/work-items/RE-001-node115-part-foundation-44-proof
s=src/node115-rng-refill
export CARGO_BUILD_JOBS=2
make doctor
make verify
python3 -B "$p/verify.py" >work/f44-replay.log
cmp "$p/offline.log" work/f44-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml"
cargo +1.95.0 test --offline --locked --manifest-path "$s/Cargo.toml" --release
cargo +1.95.0 clippy --offline --locked --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
```

No detector body, entropy, SIMD execution, concurrency, calling convention
or compiler-byte equivalence claim. All five refill FDEs already have
vendor catalogue entries. No new registerable window or gate change.
