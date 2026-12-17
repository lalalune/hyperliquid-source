# RE-005 #3912: TWAP unsigned writer growth and result-record recovery

Component: action-wire. Encoding only. Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base: `b659f4b9e` (full revision in inputs.json), the coordinator's w10 snapshot.
Independent MIT Rust; no captured instructions executed or emulated.

## Increment and overlap

`src/node115-twap-action-wire/uint_result_growth.rs` recovers the complete
unsigned writer's **valid-buffer behavior**, including successful growth and
all 16 result bytes. The new crate integration-test module compiles this source.
It is not yet exported by the existing library: prior evidence pins lib.rs.
No dependency, shared registry, old packet or gate changes.

The older part-action-wire-10-proof Rust function only models denied growth.
RE-015-rmp-write-uint-b-115 already records a Python model of growth and result
stores; these are reused established semantics, **not newly discovered behavior**.
The supplied earlier commit `4cbc920090ff91652414b59b4ccdf2f52f444319` exists in
Git but is absent from this snapshot. Its fixed-u64 Rust recovery and original
raw evidence remain untouched. This increment covers the full minimal-width
parent, successful growth at every width, exact result padding, and result reuse.
It does not repeat the earlier fixed-u64-only test as its deliverable.

The catalogue contains existing compiler windows for the three width helpers
(node115-w20-rmp-serde-a-*), not a new claim for those bytes here. The seed file
has no inferred address seeds. No coverage extent or identity credit requested.

## Original evidence and ownership

ELF virtual addresses; the checker maps them through executable ELF sections.
Actual .eh_frame FDE extents, complete disassembly and local CFG traversal are
rechecked, with calls treated as returning. Structural reachability does not
prove feasibility of the defensive reserve branches.

| Function | Half-open extent | Instructions | Direct calls |
| --- | --- | ---: | ---: |
| unsigned writer | 0x3d517e0..0x3d51a52 | 164 | 8 |
| fixed u16 | 0x3d51d10..0x3d51e9d | 108 | 4 |
| fixed u32 | 0x3d51f40..0x3d520cb | 108 | 4 |
| fixed u64 | 0x3d520d0..0x3d52264 | 108 | 4 |

Two checked calls at 0x46abfa4 and 0x46abfde connect the TWAP cancel encoder
FDE 0x46abec0..0x46ac018 to the parent. Earlier cancel evidence establishes
its asset and TWAP identifier fields. This is a focused path, not a global
xref census. Shared helpers retain their existing foundation attribution.

The parent selects fixint, cc, cd, ce, cf at 128, 256, 65536 and 2^32.
The helpers commit their marker before checking payload room and store the
payload only after the complete reservation succeeds. Growth requests use
max(8, 2*capacity, required). Calls go to finish_grow 0x43bd550 and defensive
reserve 0x43bd910; the former's checked byte-layout limit is isize::MAX.
Native Vec state is capacity/pointer/length at offsets 0/8/16.

The parent writes a full u64 status (0 marker failure, 1 data failure, 2 success).
Failure overwrites the next eight bytes with little-endian 0x2600000003.
Fixint success writes only bytes 8 and 9 (0 and value). Tagged success writes
only byte 8 (cc/cd/ce/cf). Other bytes retain earlier contents. Tests preserve
this distinction, including an error followed by two successful writes.

`observations.txt` contains 34 selected original instruction records plus two
xref bytes. `results.json` retains complete body hashes, CFG branch edges and
all 20 direct call sites. No whole binary dump is copied.

## Reproduce

From the assigned repository root, with the authenticated ELF, Python 3.12.3,
capstone 5.0.7, pyelftools, and rustc 1.95.0 (59807616e):

```sh
p=research/work-items/RE-005-i3912-action-wire-rebuild-uint-result-growth
python3 "$p/replay.py"
CARGO_BUILD_JOBS=2 cargo test --locked --offline \
  --manifest-path src/node115-twap-action-wire/Cargo.toml \
  --target-dir work/worker16-uint-result/cargo
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --check
```

Replay needs no arguments. Optional --write refreshes only this packet's derived
files. Rust probes use edition 2024, optimization 0 and 3, overflow checks on,
and sequential rustc builds. Only newly authored Rust executables run. All
temporary builds are under ignored work/. Inputs.json pins code and parsers.

147,436 cases per build agree byte-for-byte between optimization levels and
with an independent Python specification derived from the checked stores:
all capacities 0..12 and all valid lengths, three growth-failure schedules,
all byte values plus wider boundaries and 32 deterministic wide values;
then the complete u16 domain with an exact-room prefixed buffer. Per build:
3,900 marker failures, 4,572 data failures, 138,964 successes. Comparisons include
prefix bytes, output bytes, logical capacity, ordered growth requests, and the
entire result record. Output SHA-256 is in results.json; cases.txt is a compact
sample. Two unit tests cover layout limits without huge allocations, invalid
constructors, and reuse of a result record after failure.

Seven compiled Rust mutants are rejected (fixint/u16 cutoffs, marker, endian,
minimum growth, data status, success padding). Thirty-four target-operand bit
mutations are rejected by the static anchor validator independently of the
whole-ELF digest. Digest/FDE/CFG checks fail closed.

## Actual compiler comparison and limits

The fresh opt-level=3 monomorphization is **1,102 bytes versus 626 target bytes**:
raw identity is false. `compiler-body.bin` is the unmodified compiler section
slice. Seven real RELA records are retained with type, addend, symbol/section
and section-function referents. They include GOTPCREL references to grow_one
and memcpy and PLT32 section references to the safe allocation/request path.
There is no justified target placement for those different helpers; none is
invented. Zero masks, zero placed relocations, no normalized-match claim.
The target's helper destinations are retained independently. This is behavioral
recovery with an explicit negative code-generation result, not binary identity.

The safe buffer tracks logical capacity separately from host allocation rounding.
The growth callback stands for allocation success/refusal. Native pointers,
allocator implementation, allocation exceptions/panics, corrupt Vec states,
defensive reserve branches, unwind metadata and whole-component identity remain
unrecovered. Host allocation must succeed for policy-allowed requests in the
small tested cases. Layout arithmetic is checked separately at isize limits.

`make doctor` passed (analysis_ready true, exact_rebuild_ready false).
`make verify` failed before this work on an unrelated existing packet digest
for src/clearinghouse/src/margin_tiers.rs; the failure is retained in validation.txt.
No failure was repaired or suppressed. Focused Cargo tests and replay pass;
coordinator retains responsibility for full-suite/catalogue validation.
No inventory or literal interpretation was changed, so make reproduce is not
required for this instruction-level recovery. Next: export the recovered writer
when existing source pins can be updated, then compare a native-layout build
with independently bound allocation helper calls and unwind metadata.
