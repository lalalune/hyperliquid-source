# RE-001 #3929 · Chain and Take size hints over flattened iterators

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b63d786729. Foundation, dependency rust-core. The three S3 residual
rows at unwind indices 16626, 16637 and 16638 have empty attribution. This packet
asks which iterator adapter, state sizes and row strides reproduce them.

## Observations

The three .text FDE ranges use ELF VAs with file offset equal to VA minus
0x1000. All read through RSI and write a lower bound and optional upper
bound through RDI. For the two Chain bodies, with both sides exhausted they return (0, Some(0)).
The lower bound sums saturate at usize::MAX. Overflow of an upper bound
sum clears the option tag. Differences between two pairs of pointers are
scaled by row width and added on the deque paths. Other branches read
stored counts. The optional outer pointer at 0x229ea8c can suppress the
upper bound even when the current inner counts are exact.

| FDE, end exclusive | Second side offset | Outer stride | Inner strides | Instructions | Raw bytes |
|---|---:|---:|---|---:|---:|
| 0x229b270..0x229b520 | 104 | 288 on second side | 168 | 153 | 688/688 |
| 0x229e160..0x229e7bc | 264 | 56 | 96, 112 | 361 | 1628/1628 |
| 0x229e7c0..0x229ecb8 | 168 | optional pointer | 112, 96 | 295 | 1272/1272 |

Each caller below issues two pairs of calls, first to an iterator step
and then to the same hint. census.py checks the instruction boundaries
from each caller FDE start and retains the call bytes in census.json.

| Caller | Step | First hint | Second hint |
|---|---|---|---|
| 0x2379b70 | 0x229ac90 | 0x2379bcc | 0x2379ceb |
| 0x2346690 | 0x229cf20 | 0x23466c0 | 0x23467f0 |
| 0x2369600 | 0x229bce0 | 0x2369630 | 0x2369760 |
| 0x236d510 | 0x229c670 | 0x236d572 | 0x236d723 |
| 0x23792e0 | 0x229d8b0 | 0x2379342 | 0x23794f3 |

The step at 0x229cf20 advances by 56 at 0x229d00d, 96 at 0x229cf9a
and 112 at 0x229d428. It stores 4 at 0x229d38f before reading the other
side at +0x108. At 0x229c670 the advances at 0x229c6dc and 0x229ca9d
are 112 and 96. It clears a pointer at +8 at 0x229c71c and stores 2
at 0x229ca17 before switching sides at +0xa8.

## Inference and implementation

At 0x229b270 the extra word at +0xd0 limits both bounds. The zero case
returns (0, Some(0)). An unknown upper bound becomes Some(limit).
The step at 0x229ac90 decrements that word at 0x229acc1 and stores it at
0x229acc4. It switches sides at +0x68, advances an inner pointer by 168 at
0x229ad5d and an outer pointer by 288 at 0x229ada5. This matches Take
over two chained flat maps. The probe uses two captured words per side
and an opaque conversion to Vec of 168-byte rows. The actual conversion
and types are unknown.

The two larger symbols are core Iterator::size_hint for Chain. The probe
uses a map with VecDeque and BTreeMap storage. In first(), a 24-byte outer
key and a 32-byte inner map form a 56-byte row. The 72-byte outer iterator
and two 96-byte inner states (72 plus the captured key) give 264 bytes.
In second(), two 72-byte states, the fused optional iterator and one
captured word give 168. Inner rows use one word and 11 or 13 more words.
These are layout models. Exact key types, values and business ownership
remain unknown. The collection drivers instantiate the adapters and never
run. The step and collection functions themselves are outside the comparison.

## Replay and controls

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0 (59807616e), run

```sh
p=research/work-items/RE-001-node115-chain-hints
mkdir -p work
python3 -B "$p/census.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The probe has no dependencies beyond the sysroot. The script runs the
following in each fresh temporary directory under work/. The linker is a
no-op. Only the compiler's post-ThinLTO relocatable objects are inspected.

```sh
rustc +1.95.0 --edition=2021 -Copt-level=3 -Coverflow-checks=yes -Clto=thin -Csave-temps -Clinker=true -Ccodegen-units=16 probe.rs --out-dir .
```

A direct wrapper around size_hint initially gave 1522 and 1165 bytes.
Collecting the chains into vectors with 16 codegen units reproduced all three
complete STT_FUNC sections twice. bodies.bin holds their unmodified bytes
in address order. Changing row widths from 96 to 88 and 168 to 160 gives identical
lengths but different bodies. Single-bit flips at every byte, truncations
and one-byte shifts fail. The duplicate at 0x5ab9560 is verified and excluded.

All instructions are reachable by direct branches or fallthrough. No
body contains calls, RIP-relative data references, vtable dispatch or text
relocations. No masks or placement. The CIE and FDE bytes match outside
the FDE's CIE backlink and initial PC. There is no LSDA. See census.json
for the raw records. No gate change. Next recover the output row layouts
of the paired step functions from the five collectors.

For regeneration use `python3 -B "$p/census.py" --write --register`, refresh
MANIFEST.sha256, stage the packet and run `make catalogue`. Registration
uses tools/register_census_delta.py and routes all three rows to dep-rust-core-02.
