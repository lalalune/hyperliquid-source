# RE-008 · Consensus proposer ordering on Linux x86-64 node #115

Issue #3926. Base 51380396669285a5593aaed6525116922d3c9dec.
Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs. Static analysis only. Neither captured executable
nor the linked release harness is run.

## Evidence

Change types: non-ui

Proof of change: Two previously unregistered short sorts in the
[proposer selection path](../RE-008-proposer-selection-115/PROOF.md) now
have complete compiled comparisons. The earlier packet establishes the
conditional value relation and records the 57 caller edges. Here GNU objdump
independently finds these three E8 calls in the decoded FDE
`[0x595cb30,0x595e5b8)`. Both callees have the same extent as their respective
rebuilt STT_FUNC and FDE. Both are Rust core specializations, counted under
`rust-core` with consensus attribution.

| Caller sites | Complete target FDE | Compiled operation | Equal outside fields | Raw equal |
| --- | --- | --- | ---: | ---: |
| 0x595e1b9 | 0x53ddc30..0x53ddde8 | insert_tail, event order | 432/432 | 432/440 |
| 0x595df32, 0x595e191 | 0x53eaec0..0x53eb03d | insertion_sort_shift_left, fallback rank | 373/373 | 373/381 |

The event loop advances by 32 bytes. At 0x53ddc4b it transforms the high
bit of nonnegative time words and complements negative words before unsigned
comparison. Ties compare the tag at +8, then 20 bytes at +9 for two present
keys. The fallback path at 0x53eaf4f compares the preceding count against
the incoming count, branching at 0x53eaf80 to skip movement if the preceding
count is larger. Equal counts compare the preceding key to the incoming key
at +8 and skip movement on a nonnegative result. Thus both fallback fields
descend. These observations informed the independent Time ordering and
Reverse tuple key in `harness/src/main.rs`. Original type names and the
source spelling of the sort calls remain unknown. A trial with
`sort_unstable_by(|x,y| y.cmp(x))` also produced 381 bytes but changed loop
branches starting at +274. Length alone was insufficient.

The only masks are four signed disp32 fields. At event offsets +110 and
+223 the instructions are a RIP-relative indirect call and a GOT load into
RBP (called at 0x53dddc0). At fallback +171 and +304 both are indirect
calls. Each rebuilt .rela.text entry is R_X86_64_GOTPCREL with addend -4.
The stripped node retains the instruction forms and dynamic relocation,
without the static linker records. Each decoded next-IP plus displacement
lands on the unique R_X86_64_GLOB_DAT memcmp@GLIBC_2.2.5 slot in that ELF,
0xbb0c8 in the recorded build and 0x64dfb50 in #115. The raw compiled
excerpts in `bodies.bin` retain their original displacements. Target hex,
source symbols, field records and every difference are in `records.json`.

Test results: On Linux x86-64 with Python 3.12.3, GNU binutils 2.42 and
rustc 1.95.0 (59807616e 2026-04-14), two clean offline Cargo builds produced
identical excerpts and relocation records. One bit per byte was flipped
separately on both sides, including the displacement bytes. All 1,642
mutations were rejected. Tests also cover wrong relocation kind, symbol,
addend, destination, truncation, tie breaks and the 20-row threshold.

Runtime logs: [Offline comparisons and tests](offline.log). Reproduce from
the repository root with the vendored lock, a C build toolchain and rustup.

```sh
P=research/work-items/RE-008-node115-consensus-high-proposer-order
python3 -B "$P/verify.py"
python3 -B -m unittest -v tests/test_consensus_high_proposer_order_115.py
export CARGO_TARGET_DIR="$PWD/work/proposer-test"
(cd "$P/harness" && TMPH=$(mktemp -d) && CARGO_HOME="$TMPH" cargo test --offline --locked && rm -rf "$TMPH")
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier uses separate empty Cargo homes and target directories for
`cargo +1.95.0 rustc --release --offline --locked -- -C link-arg=-Wl,--emit-relocs`.
The manifest sets edition 2021, opt-level 3, ThinLTO, overflow checks and
tikv-jemallocator 0.6.0. Linker or toolchain layout changes can invalidate
the recorded source hashes. No bytes are placed or rewritten to compensate.

## Limits

Two relocation-qualified matches, zero raw-equal bodies. This comparison
does not establish the allocator profile of #115, the implementation behind
dynamic memcmp, unwind metadata identity, full proposer equivalence or a
consensus denominator. No progress gate changes. Next trace the 21+ row
paths through the stable sort wrappers to their specific merge helpers.
