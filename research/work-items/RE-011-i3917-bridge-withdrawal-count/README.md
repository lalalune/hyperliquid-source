# RE-011 · #3917 · Withdrawal outstanding-count predicate

Component: bridge. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline: `9b586d10f9`. Scope: the unregistered upper-half FDE
`0x43523d0..0x435284e` (1,150 bytes), reached from withdrawal signing.
No new windows, dependency credit, denominator change or gate change.

## Binary observations

The call at `0x44d7765` reaches `0x368acd0`; its call at `0x368b33c`
reaches this count. The following unsigned guard rejects values above
2,199. The preexisting handler packet covers the surrounding creation guard.
The [disassembly](target.asm) and verifier pin the following refinements
of the open predicate question in the upper-residuals packet:

* Outer deque rows advance by 104 bytes. The other branch calls the
  B-tree iterator at `0x37c5300`. Inner deque rows advance by 96 bytes;
  both other branches call `0x37ccf90`.
* The status byte at the outer value selects a pointer to the decided
  payload only for tag zero. With a decision, the inner row's first
  qword and following 20 bytes are compared. Equality jumps to a zero
  contribution, without searching that row's voter map. The comparison
  covers both the amount and address of the existing Payload model.
* With no decision, or with a different payload, the voter membership
  branch is the same. The flat map calls `0x45521d0` at `0x43525d6`
  and `0x4352716`; zero in RAX contributes one. The tree calls
  `0x35bd940` at `0x43526b5` and `0x43527ae`; its result tag is inverted
  before accumulation. These helper addresses are already registered
  as rust-alloc, not first-party bridge code.
* Inner accumulation has an overflow branch. The count is also checked
  against the inner iterator length. The outer accumulation at
  `0x43527e5..0x43527ff` saturates on carry. A decided outer entry can
  therefore still contribute other payloads; the function does not simply
  skip the entire entry or count every recorded signature.

The verifier decodes call sites from their containing FDE starts, checks
all nine direct destinations against actual FDE starts, and rejects a
redirect to another valid FDE at every site. Eleven instruction sequences
pin the guard, row sizes, equality filter, membership results and sum.
All single-byte changes within those sequences are rejected (174 controls
including the nine redirects). It checks the absence of registry overlaps
before and after its builds.

## Rust experiment and tests

The independently authored, committed signature-trackers probe already
expresses this filter in `tally::count`. Its original candidate is 2,662
bytes. It inlines B-tree iteration, whereas this FDE calls it three times.
The only release-source change in this experiment routes the Large arm of
`base::Iter::next` through the committed [tree_next.rs](tree_next.rs)
helper with `inline(never)`. Both flat and tree iterator semantics remain
those of the existing probe. The outlined candidate is 1,098 bytes.
This isolates one codegen obstacle but **does not produce a match**.
The accumulator control flow and register allocation still differ.

The verifier makes two fresh build directories for each variant, uses
Rust 1.95.0 with `--offline --locked`, and requires identical candidate
bytes and actual call-symbol records across both builds. It finds the
candidate through the compiled `a368acd0` caller's SatSum call, rather than
choosing a similarly sized unrelated function. Each full linked candidate
and its disassembly are retained as original.bin/asm and outlined.bin/asm.
No target operands are inserted and no relocation mask is used. Because
extents differ, neither candidate is registered or assigned aligned-byte
credit. The parent Cargo manifest and lockfile provide the real build
inputs; no dependency versions are invented here.

[count_tests.rs](count_tests.rs) is compiled into both temporary probe
variants. Three tests check both map representations, empty and multiple
entries, exact decided-value exclusion, changing either amount or address,
absent and other voters, and saturation at usize::MAX. These are tests of
the source model constrained by the static observations, not execution of
the captured binary. The allocator in the probe is its existing libc stand-in.

## Evidence and remaining work

Run `python3 -B research/work-items/RE-011-i3917-bridge-withdrawal-count/verify.py`.
The verifier runs the relevant `cargo +1.95.0 test --offline --locked`
commands itself. `--write` refreshes only this packet's candidate artifacts
and records. [offline.log](offline.log) records the builds, tests, exact
anchors and rejected controls. Python 3.12, Capstone 5.0.7, GNU objdump 2.42.
Target analysis is static; only the independently built Rust tests execute.

This resolves the predicate more precisely and reduces the codegen search
space. The count FDE remains unrecovered; original compiler context,
complete callee equivalence and the whole bridge denominator remain open.
Next investigate the saturating outer fold's branch layout without changing
its established semantics. The full component identity gate stays false.

Repository validation: `make verify` passes after hydrating previously missing
Git LFS evidence objects. `cargo +1.95.0 test --offline --locked --manifest-path
src/bridge/Cargo.toml` passes (138 tests). `make test` was interrupted at file 43 of 3,443
and is **incomplete**. Its earlier ABCI closure failure was a missing generated
`work/index/node-115-fde.tsv`; `make fde-index` and the isolated two-test retry
passed. No complete-suite pass is claimed. The initial `catalogue-check`
reported stale baseline byte coverage; `make catalogue` regenerated its
outputs from the existing registry, without any registry edits by this packet.
The regenerated `make catalogue-check` passes. Those generated metric changes are not progress attributable to this experiment.
