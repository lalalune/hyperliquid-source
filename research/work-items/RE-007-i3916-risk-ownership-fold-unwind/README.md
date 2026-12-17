# RE-007 #3916: fold unwind ownership and the complete 11-byte extent discrepancy

Component: risk. Target: Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source checkout: `dd7815bc9cfa4c43f3c346398ac1e0adbb4cac75`.
New evidence only; no source, old packet, registry or gate changes.

## Question and overlap

The mark-collect packet leaves a 636-versus-647-byte fold mismatch and infers
that the two target bounds calls unwind to different pads. The previous
worker-dispatch packet explicitly excludes LSDA. This packet resolves the
exception-table edges, allocation ownership on each unwind path, and an
exhaustive region decomposition of the extent gap. Funding-collect covers
normal loop semantics, not these exception-table edges. Search found no prior
`0x222a00`, `0x24e5f57` or `0x24e5f59` analysis in packet Markdown/Python.

The one authorized fetch succeeded to `a3b36188d`; scoped diff against fetched
main showed only this worker's previous packet among risk/funding/#3916 paths.
The seed catalogue has zero inferred address seeds; the mark-collect packet
and its five extent-mismatch records remain the relevant existing comparisons.
No inventory or literal interpretation is used here.

## Binary observations

Coordinates are original ELF VAs. The FDE at `0x111a3e4` covers
`[0x24e5d00,0x24e5f87)`, 647 bytes / 165 fully decoded instructions.
Its CIE specifies LSDA encoding `0x1b`; its augmentation points to
`.gcc_except_table:0x222a00`. The 33-byte LSDA has omitted LPStart and type table,
ULEB128 call-site encoding, a 29-byte call-site table, and five action-zero rows.
`observations.json` preserves raw LSDA, full body hash, ranges and every call
association. `cleanup.tsv` preserves selected original instruction bytes.

| Protected range (exclusive end) | Call site | Landing pad | Allocation source |
|---|---|---|---|
| `0x24e5e4c..0x24e5e5d` | pricing `0x24e5e57` | `0x24e5f5b` | saved input capacity/pointer |
| `0x24e5e9e..0x24e5ea9` | growth `0x24e5ea3` | `0x24e5f3b` | stack vector at `rsp+0x10` |
| `0x24e5f1d..0x24e5f2a` | bounds A `0x24e5f24` | `0x24e5f59` | jump to `0x24e5f5b` |
| `0x24e5f2c..0x24e5f39` | bounds B `0x24e5f33` | `0x24e5f57` | jump to `0x24e5f5b` |
| `0x24e5f39..0x24e5f87` | deallocation and resume | zero | no local landing pad |

Every call belongs to exactly one row; call ends and LSDA boundaries/pads land
on instruction boundaries. All direct intra-FDE branches are checked.
GOT references resolve through symbol-zero `R_X86_64_RELATIVE` records:
pricing `0x44d9060`, growth `0x59621c0`, both bounds calls `0x1680cbf`,
deallocation `0x635de30`; resume directly calls `0x63f0a50`.

The bounds pads are distinct addresses but have identical ownership: both
jump to the pricing cleanup at `0x24e5f5b`. Different pad addresses alone do
not explain why the compiler could not merge the calls. That stronger causal
interpretation of the earlier packet is unsupported.

The fold saves input capacity in `rbp` and allocation pointer through `r10` to
`rsp+8` before either bounds branch or pricing call. Growth receives a pointer
to the copied vector at `rsp+0x10`. Its landing pad reloads capacity from
`rsp+0x10` and pointer from `rsp+0x18`, then shares the deallocator path.
Zero capacity bypasses deallocation; nonzero capacity becomes
`rsi = capacity*24` (machine-width arithmetic), `rdi = pointer`, `edx = 0`.
The exception pointer is preserved in `rbx` and passed to resume.
There is no per-element destructor in these cleanup blocks.
This is static ownership under the x86-64 unwind ABI, not proof that a helper
throws or that its allocator behavior is correct. Semantic helper names remain
inferred; addresses, bytes, relocations and dataflow are observations.

## Fresh Rust comparison

The existing independently authored `src/node115-risk-mark-collect` was built
unchanged, offline, with pinned rustc 1.95.0 and two jobs. Its unique
consume_iter symbol remains 636 bytes / 161 instructions. `compare_source.py`
parses its linked ELF FDE/LSDA and checks all five calls. It has four rows and
one merged bounds call. Pricing and bounds also converge to input-allocation
cleanup; growth has separate stack-vector cleanup. Source offsets, LSDA bytes,
body hash and symbol are saved in `source-comparison.json` / `source-cleanup.tsv`.

These disjoint partitions cover every byte of both bodies:

| Region | Target bytes | Source bytes | Source minus target |
|---|---:|---:|---:|
| Entry through ordinary return | 541 | 544 | +3 |
| Bounds-panic blocks | 30 | 25 | -5 |
| Growth-specific cleanup | 28 | 28 | 0 |
| Landing-pad trampolines | 4 | 2 | -2 |
| Shared cleanup through resume call | 44 | 37 | -7 |
| Total | 647 | 636 | -11 |

The gap is not simply the extra bounds call. Equal partition lengths do not
establish equal bytes. Source starts its bounds region at `+0x220` and growth
cleanup at `+0x239`; target starts at `+0x21d` / `+0x23b`.
This is a structural partition, not aligned-byte comparison, normalization or
proof of a single compiler cause. No new Rust implementation is claimed.
One fresh build was performed; two-build reproducibility was not measured.
Two existing tikv-jemallocator cfg warnings were emitted; the build succeeded.

## Replay and verification

From the authorized repository root:

```sh
mkdir -p work/worker23-followup
make -j2 doctor verify > work/worker23-followup/doctor-verify.log 2>&1
CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=2 \
 CARGO_TARGET_DIR="$PWD/work/worker23-followup/build" \
 RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0" \
 cargo +1.95.0 build --release --locked --offline -j2 \
 --manifest-path src/node115-risk-mark-collect/Cargo.toml \
 > work/worker23-followup/build.log 2>&1
python3 research/work-items/RE-007-i3916-risk-ownership-fold-unwind/check.py
python3 research/work-items/RE-007-i3916-risk-ownership-fold-unwind/compare_source.py
python3 research/work-items/RE-007-node115-risk-mark-collect/verify.py
sha256sum -c research/work-items/RE-007-i3916-risk-ownership-fold-unwind/source-inputs.sha256
sha256sum -c research/work-items/RE-007-i3916-risk-ownership-fold-unwind/MANIFEST.sha256
```

Checkers accept `--write` to regenerate only their own packet outputs.
Python, pyelftools, Capstone and rustc versions are in `environment.txt`.
The source comparison retains unnormalized body hashes; changed toolchain/link
layout can fail replay and requires inspection. `source-inputs.sha256` pins the
existing crate manifests, lock and Rust sources. No imported source was copied.

`make -j2 doctor verify` passed: analysis ready / exact rebuild not ready;
39 imported files and pinned repositories, 9659 existing manifests / 70589
entries verified, one grandfathered row. Focused replay is in `offline.log`.
Eleven controls reject merged bounds landing pads, truncated LSDA, wrong encoding,
non-boundary pad, shortened FDE, wrong growth capacity/pointer slots, wrong
panic jump, wrong allocation stride and two non-FDE starts. Mutations exist
only in checker memory. No captured code is executed. Full suite/catalogue
remain assigned to the coordinator. No inventory/literal work was performed,
so `make reproduce` was not required.

A local controller heredoc initially failed with “no space left on device”
before execution. Passing the same remote work as a quoted argument succeeded;
no repository failure was bypassed.

## Limits and next question

All five original extent mismatches remain open. This completes the bounded
fold unwind ownership and extent-partition question, not exception handling
for the scheduler/helper/join. Helper internals, personality implementation and
full helper/data closure are unproved. No identity, equivalence or gate claim.

Next: compare independently authored compiler/layout variants against these
specific LSDA/cleanup constraints, preserving complete unequal extents until
instruction bytes and helper/data relocations are justified.
