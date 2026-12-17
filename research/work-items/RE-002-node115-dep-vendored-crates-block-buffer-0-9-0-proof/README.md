# RE-002 #3929 · block-buffer 0.9.0 caller boundary

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The build-provenance packet records the directory and version. The vendor
inventory records only src/lib.rs and five in-line coordinates. The relocation
addends for all five Location records at 0x64c28d8 through 0x64c2938 (stride
24) point to the same 67-byte vendored path at 0x43c1a3. Six RIP-relative
LEAs reuse those records, including 214:9 in both bodies. An additional LEA
at 0x5c5f78a resolves via 0x64c2950 to sha2-0.9.9/src/sha512.rs 30:9.
That public source adds input length shifted left three to Engine512.len
and calls input_blocks. Its finish uses len128_padding_be.

Coordinator candidates, absent from the overlapping byte-coverage windows
checked on ca525dd2bdd1548890075e17cafe9bb93f36adc2, are half-open ranges.

| Inferred caller | FDE VA | Range | Equal unmasked | Relocation fields |
|---|---|---|---:|---:|
| Engine512 finish | 0xfe02b4 | 0x5c5f540..0x5c5f66a | 254/254 | 11 |
| Engine512 update | 0xfe02f4 | 0x5c5f670..0x5c5f7a4 | 256/256 | 13 |

The verifier checks raw PC-relative .eh_frame initial locations and ranges
against the indexed extents, decodes every instruction and checks all local
branch destinations against instruction starts. No alignment trap bytes
between functions are included. The normal returns are 0x5c5f630 and
0x5c5f774. Remaining blocks contain failure paths.

Update performs a checked 128-bit bit-count addition at +0x40, checks
128 minus position (+0xd0), and uses the buffer at +0x50. A short input
copies and advances position. Filling an existing partial block resets
position before the one-block call. Bulk processing uses length >> 7,
including a possible zero count, then copies length & 127 bytes. Finish
flushes position 128 before writing 0x80, rejects larger positions and
splits when the incremented position exceeds 112 (original 111 fits,
112 spills). Two bswaps place the length at +0xc0 through +0xcf, followed
by the final call and position reset.

## Comparison and limits

The independent MIT caller uses the published block-buffer crate (MIT OR
Apache-2.0), without block-padding. The probe manifest is generated in work/
for this experiment only. PINS in verify.py includes both vendor inventory
archive hashes and three supporting build inputs. sha2 is a source check
only. Rust 1.95.0 release with overflow checks reproduces both shapes.
An earlier external Rust callback taking borrowed arrays and slices produced
262/310 bytes (finish/update). A local non-inlined forwarding helper with
a borrowed slice produced 259/308. Passing raw pointers across that opaque
boundary retained the post-call position reload and check in finish.
These are compiler sensitivity results. The original ABI, flags, exact
dependency graph, forks and private edits remain unknown.

Only the four-byte compiler relocation fields (PC32, PLT32, GOTPCREL)
are excluded from equality. offline.log lists field offset, resolved target
VA and role or target<-probe coordinates. Five direct calls converge on
the separately checked FDE 0x5c63e10..0x5c63eb5. The probe leaves that
implementation opaque. memcpy and memset use dynamic symbols. Panic names
are inferred from probe symbols paired with target relative GOT addends.
The six block-buffer coordinates agree exactly. The seventh location
differs (sha2 30:9 versus caller.rs 24:5). Neither diagnostic data nor
helper bodies are claimed equal. No full crate identity, runtime result,
registered coverage or gate change follows.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, commands below. Use the submitted commit for replay.
- Proof of change: two complete relocation-normalized caller comparisons, 146 instructions, 13 local jumps. Four independent one-bit corruptions in target copies reject a changed register and a redirected helper call per body.
- Runtime logs: [offline.log](offline.log) records static verification only. No node execution.

Prepare missing pinned archives once from crates.io or copy the same files
from a local Cargo cache. The verifier checks every hash before extraction.

```sh
mkdir -p work/bb-inputs
for spec in block-buffer-0.9.0 sha2-0.9.9 generic-array-0.14.7 typenum-1.18.0 version_check-0.9.5; do
  curl -fsSL "https://static.crates.io/crates/${spec%-*}/$spec.crate" -o "work/bb-inputs/$spec.crate"
done
```

From repository root with Capstone 5.0.7 and pyelftools 0.32 installed:

```sh
P=research/work-items/RE-002-node115-dep-vendored-crates-block-buffer-0-9-0-proof
python3 "$P/verify.py" >work/bb-replay.log
diff -u "$P/offline.log" work/bb-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
