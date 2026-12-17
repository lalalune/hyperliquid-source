# RE-002 #3929 · bincode-fork at the EvmKvsMsg row boundary

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b7afab26968638c5f50e58fd5f8796fe725a398a. Only this packet changes.

## Evidence

Change types: non-ui

Test results: Baseline make doctor and make verify passed. Exact rebuild readiness remains false.
Run from the checkout root with work/index/node-115-fde.tsv present.

```bash
p=research/work-items/RE-002-node115-dep-forks-bincode-fork-proof
bash "$p/build.sh"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Runtime logs: [Offline transcript](offline.log). Only the rebuilt Rust probe runs.
Use --emit on verify.py to regenerate the two hex files from compiler output.

Proof of change: The [EVM caller probe](../RE-005-node115-serialization-evmkvs-decode-from-slice/)
used a stub for the row. [Transport](../RE-012-node115-transport-evm-decode/)
already identified a sibling. Here the [MIT pair source](../RE-012-node115-gossip-evm-pair/)
rebuilds the second row at its own addresses. Registerable candidates for review follow.
Both files are hex, offset zero, no residual masks.

| VA range, exclusive end | File | Comparison |
|---|---|---|
| 0x4e04cc0..0x4e04e89 | linked.hex | New node-runtime row, 407/457 raw, 14 placed fields, 457/457 |
| 0x5824b60..0x5824c59 | reader.hex | Existing node115-fp-re008-blob-reader-5824b60, wave3 245/249 to 249/249 |

The latter replays the [previous full comparison](../RE-008-node115-consensus-blob-reader/)
on the [wave3](../RE-008-i3926-consensus-relocations-wave3-115/) partial placement.
It adds no function. The field at +26 calls the separately linked 229-byte u64 decoder
at 0x5821250. The callback at 0x4e04fc0 is already registered and matches 89/89 raw.

## Observations

The verifier checks the four [inventory](../RE-002-node115-vendor-inventory/) paths,
[provenance](../RE-002-build-provenance/) count and first file offset against .rodata.
Thirteen RELATIVE pointers lead to matching length and line/column records.
At 0x5821a72 the caller references lib.rs 171:22 via 0x64b0f20.
Its invalid-tag arm references EvmKvsMsg. Tag zero loads the row into RDX at
0x5821993 and calls 0x5825670. That body saves RDX in R14, scales the count
by 32 and calls R14 at 0x58257a0. Six indexed ranges are checked against
.eh_frame PC-relative FDE headers, full instruction decoding and local branch targets.

The two fields pass the same u8 decoder address to 0x5824b60. That specialized
reader checks budget (tag 2) and remaining input (tag 1 before allocation).
Passing a callback does not imply its invocation. The row compares buffer length
to capacity, conditionally shrinks and releases the first allocation on a second
error. This supports two boxed byte slices. The Rust tests cover short first and
second fields, budget precedence, trailing input and five length boundaries.

The linker selects by fresh object symbol, checks relocation types and applies
S + A - P with addend -4. Helper VAs come from the existing callback and reader
windows. Shared allocator slots and unwind PLT follow the
[sibling bindings](../RE-012-i3927-node-runtime-bound-relocations/) with dynamic
relocation checks. No target row fields supply displacements. Substituting the
sibling reader or flipping any one byte's low bit fails equality.

## Build and limits

build.sh extracts the pinned primitive literal as data and compiles the existing
bytes.rs, read.rs and main.rs with rustc 1.95.0, checked arithmetic, opt-level 3,
one library codegen unit for bytes/read, PIE libraries and final ThinLTO.
The original allocator lock failed offline on cc 1.13.0. probe.lock uses cached
cc 1.12.0 and find-msvc-tools 0.1.16 instead of 0.1.17, retaining tikv-jemallocator
0.6.0 and the same sys crate. The unplaced pair equals the prior compiler artifact.

The new build's bytes::bytes is also 249 bytes but only 127 agree raw. There is
a non-relocation mismatch at +44. The reader candidate therefore uses the separate
RE-008 build. This is a cross-build comparison. The local src/bincode-fork
0.1.0 is a reconstruction. Neither its version nor these probe pins establish
the original private revision, Cargo graph, flags or exact source. No credit for
the enclosing caller, vector loop, allocator internals, unwind metadata or whole
ELF is claimed. No registry or gate changes.
