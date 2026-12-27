# RE-004 #3908 · Spot dust selector and Rayon collection

**Target** Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new matched window, `0x3d9d790..0x3d9da8d`. The 2,816-byte selector at
`0x38d9ee0` remains open. This packet gives it no byte credit.

## Placement in the exchange

The strong Assets lead comes from the panic location
`l1/src/spot_meta.rs:1206:57`. The following complete FDEs connect that access
to the spot step in exchange begin-block processing. The names below are
inferences. The instruction addresses, signed displacements, import slots,
location strings and FDE digests are checked in `verify.py`.

| Caller | Call | Destination | Inferred role |
|---|---|---|---|
| 0x54a9c70 | 0x54acee6 through 0x64e78c8 | 0x3bf6950 | begin-block spot period |
| 0x3bf6950 | 0x3bf7ab5 | 0x3c6e0e0 | collect per-account results into a hybrid map |
| 0x3c6e0e0 | 0x3c6e11e | 0x3d9d790 | extend a vector of selected rows |
| 0x3d9d790 | 0x3d9d826 | 0x3ec0620 | Rayon producer and consumer bridge |
| 0x3ec0620 | 0x3ec0699 | 0x3915260 | scan a bucket range |
| 0x3915260 | 0x3915323 | 0x38d9ee0 | optionally emit one account and its dust balances |

A 0x70-byte bucket passes balances at its start and the 20-byte address at
+0x58. The caller checks a niche at +0x18 of the 56-byte optional result.
The selector reads the opted-out address set at +0x5c8 of the spot state,
the native-token tag and index, a separate metadata view, books, the mode
byte and current time. This is consistent with the existing exchange
implementation in `src/exchange/src/spot_dust.rs`. SpotMeta accesses inside
the selector explain the ownership lead. The compiler evidence cannot
establish the original module that defined the closure. The new Rayon
specialization is attributed to foundation / vendored-crates alongside
the immediate caller and bridge. No prior ownership is changed.

The selector's 29 static references include SpotMeta locations 119:33,
590:25 and 1206:57, `l1/src/books.rs:14:16`, two B-tree navigation locations
and a 1,209,600-second interval. The fallback timestamp at 0x4679d0 is the
packed maximum date, 86,399 seconds and 999,999,999 nanoseconds. These
values and all 18 references in the new collector are in `proof.json`.
The common metadata stride is 0x158, with decimals at +0x48/+0x49,
the ordered market list at +0x50 and deploy time at +0x120. The first
listed pair with quote index zero supplies the book of stride 0x120.

## Reconstructed behavior

The independently compiled harness uses the existing MIT L1Map and scaled
product modules, the SpotMeta layout investigation, the collection rule of
RE-001-parallel-nested-3c6e0e0 and an actual Rayon filter over an IndexMap.
It retains opaque field spans where only offsets are known. The selector
skips zero, ee, fe and opted-out addresses, then zero and native token
indices. It requires both book sides and floors the midpoint without
overflow. It uses the whole balance if positive, smaller than one lot,
within the inclusive notional threshold and available after the checked
hold addition. The threshold is 100,000,000 in the general case. Mode 2
uses 1,000,000,000 before 14 days and 100,000,000,000 at or after the
deadline. Empty selections are absent.

At 0x434f74f the overflow fallback divides the amount by the lot before
multiplying by price. A wide-precision product divided afterwards would
give the wrong result. With signed keys i64::MIN and i64::MAX, the midpoint
is 2^63 − 1. For a lot of 10^8, amount 2 fits the direct product and is
excluded by value. Amount 3 overflows, evaluates to zero notional and is
selected. Both the Rust test and the synthetic interpreter check both
sides of that decision for ring and tree books.

`simulate.py` extends RE-008-node115-begin-block-spot-dust-select. It reads
the ELF solely as data in the repository's Python x86 interpreter. All
state is synthetic. The prior price stub is removed for 147 of 148 retained
cases, leaving only `mid-max` with unrepresentable u64::MAX and u64::MAX−1
quote magnitudes at the old synthetic boundary. The Rust test uses the
same exception. The resulting lines, including visited book order, match
the retained TSV exactly. There are 53 selections, 90 absences and five
panic cases. The interpreter also checks panic locations via the TSV.
Rust tests only check whether a panic occurred.

The baseline trace includes 137 best-price entries, 136 valuation entries,
36 calls to each of the three time helpers and 56 insertions. Four more
cases use multilevel balance and opt-out trees. The output stays a ring
with 64 entries and promotes at 65 and 66. The two promoted maps take 66
and 67 dying-iterator steps on release. An opted-out account with 65
balances reads no books. Combined with four signed-limit cases these
visit 528 of 616 decoded selector instructions before branch controls.
The log lists the remaining offsets. Nine branch inversions change the
expected outcome or read trace and one preserves it. Allocation, memory
imports and panic stops are modeled boundaries. This does not validate
live scheduling, native allocation, panic unwinding or all possible inputs.

## Compiler evidence and limitations

`body.bin` holds the unlinked 765-byte post-ThinLTO function. Its raw
comparison has 701 equal bytes. All 693 bytes outside 18 four-byte
PC32, PLT32 and GOTPCREL fields agree. Each compiler field has addend −4.
Using the explicit target address plan for those fields reproduces all
765 bytes. This conditional placement check alone cannot prove the linker
would choose the same addresses. The target and compiler CIE, CFA program,
personality and LSDA agree, including nine call-site entries. Remapping
the local Rust source root to the compiler commit also reproduces the full
85-byte path and line 204 column 1 of `iter/traits/accum.rs`. An initial
unmapped build exposed a 119-byte toolchain path at the same location.
An opcode mutation and each of 18 omitted fields fail byte comparison.
Each of 18 wrong displacements passes masking and fails the edge check.

The same six-unit build reproduces the bodies of the registry accessors,
two panic helpers, reserve, list cleanup and vector drop glue. The list
cleanup differs in FDE padding. The 773-byte Rayon bridge and 934-byte
vector destructor differ in extent there. A 24-unit build reproduces the
600-byte bridge. The allocator is external. The memcpy and unwind imports
are checked by name. All helper checks remain separate from the claimed
window. The 297-byte valuation body matches in all four builds. The
650-byte best-price helper already has separate orderbook evidence. The
local first-price model has different code generation.

| Codegen units | Selector bytes | Collector bytes | Additional observations |
|---|---:|---:|---|
| 6 | 3,632 | 765 | 379-byte outer collect and 155-byte drop agree |
| 10 | 2,829 | 777 | closest retained filter extent |
| 24 | 2,606 | 759 | 379-byte outer collect and 600-byte bridge agree |
| 5 | 2,640 | 775 | 938-byte dying iterator agrees |

`negative.bin` retains all four selector bodies in table order. Each first
differs outside its own relocation fields at +0xd and has a different
FDE range. `proof.json` records offsets, masks and digests, plus compiler
helper observations as [size, relocation-qualified]. An empty list means
no separately identified matching symbol shape. This experiment leaves
the selector, full period step, unknown layouts and whole-program build
and equivalence gates open.

## Offline reproduction

The source subset used on Linux came from 7f21f18d2f99514a8d8d5c84635931ecb883bada.
The harness pins Rayon 1.10.0, rayon-core 1.12.1, indexmap 2.7.1 and chrono
0.4.38 via Cargo.lock and repository vendors. The compile-only binary
uses the allocator declaration of RE-001-foundation-entry-2dba5e0. Its
system linker is replaced with `true`. Only the authored Rust library
tests run natively. No captured code is loaded for execution. The log
combines the unedited build, object check and synthetic replay outputs,
including upstream rayon-core and chrono warnings. Rust 1.95.0, LLVM
22.1.2, GNU c++filt 2.42 and Python 3.12.3 were used.

From the repository root on Linux x86-64 with the pinned artifact and
Rust toolchain including rust-src, choose a fresh output directory.

```sh
q=research/work-items/RE-004-i3908-spot-dust-caller
out=work/re004-spot-dust-caller-build
bash "$q/build.sh" "$out"
python3 -B "$q/verify.py" --objects "$out"
python3 -B "$q/simulate.py"
python3 -B tests/test_assets_spot_dust_caller_115.py -v
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

The initial extraction used `--objects "$out" --write`. Omit `--write`
to recompare a fresh build against the packet. Without `--objects` the
verifier checks retained source bytes, target bytes, masks, destinations,
data and controls. This mode requires no compiler.
