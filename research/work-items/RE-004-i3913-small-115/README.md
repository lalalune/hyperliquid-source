# RE-004 #3913 | Perpetual user state from copied bytes

The earlier fees inventory included ELF VA `0x4816260` in set M on Linux x86-64 node
#115. This packet compares the entire serde_core specialization against
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference revision is `235301406f18926c24928a38a6b54c74c360257e`.
The [current inventory](../RE-004-node115-fees-function-inventory/README.md)
assigns this six-field UserState to risk. Its only direct caller and
position field support that attribution. The serde_core instantiation
counts once as a risk dependency under `vendored-crates`.
No gate change or additional helper, data or first-party credit is requested.

## What distinguishes the six-field record

The decoded FDE spans `[0x4816260,0x4816908)`, 348 instructions. The
only direct rel32 call or jump to its entry found in .text is the call
at `0x4a43784`. The caller FDE begins at `0x4a426f0`. It writes two
pointers and zero at rsp+0x138, +0x140 and +0x148, passes the triple
in rsi and the result address in rdi. Six duplicate-field diagnostics
in this caller establish the compact field keys. The copied-u8 iterator
and field order below are inferences tested against the compiled code.

| Sequence key | Candidate value | Result offset | Target evidence |
| --- | --- | --- | --- |
| u | Ntli | 0x48 | call 0x481657c to 0x50bef30 |
| p | PositionMap | 0x00 | call 0x48162cc to 0x517d160 |
| D | DailyScaledVlms | 0x28 | inline Expected table 0x649b638 |
| l | Time | 0x68 | call 0x4816697 to 0x4e36a50 |
| S | ScaledAndRawVlm | 0x50 | inline Expected table 0x649ad78 |
| r | ScaledVlm | 0x60 | call 0x48167f6 to 0x5479ae0 |

The success stores at 0x48164db through 0x481651e agree with a 120-byte
Rust value. The empty sequence defaults to two empty maps, zero counts
and volumes, and a timestamp with first word `0x00f6401a` and two zero
words. Chrono's default NaiveDateTime (Unix epoch) reproduces the stores.
The earlier Option<Time> model in RE-004-node115-fee-state-visitors gives
1,777 bytes and 32 relocations when substituted into this same probe.
The first nonempty byte increments the checked count and enters Ntli.
Its u8 visitor builds an invalid-type error for all 256 values. Later
field paths remain in the compiled body even though this error can stop
decoding. Cleanup scales ring capacity by 72 for positions and 24 for
daily rows. The three overflow sites use the serde_core value.rs
location at line 1096, column 17.

## Reproduce offline

Use Linux x86-64, Rust 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0,
GNU binutils 2.42, Python 3.12.3 and Capstone 5.0.7. The existing
RE-004-node115-token-info-writers/harness Cargo.lock SHA-256 is
`b222699e0f01b2b31bbafc2c68c0eb574f5d48838d9917bd23cc248532ef0f74`.
It supplies serde, serde_core and serde_derive 1.0.229, rmp-serde 1.3.0,
chrono 0.4.38 and tikv-jemallocator 0.6.0. Run from the repository root
with the locked dependencies available offline.

```sh
set -euo pipefail
p=research/work-items/RE-004-i3913-small-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
```

The two single-job release dependency builds have separate target
directories under `work/fees-perp-byte-state-115`. build.sh remaps the
serde_core path to the observed diagnostic path, then builds state.rs
with optimization, overflow checks, symbol mangling v0, 13 codegen
units, ThinLTO, one LLVM thread, inline thresholds 250 and 120 (cold)
and unswitch threshold 150. The probe reuses MIT map and volume
definitions from RE-004-fees-byte-state at 3e99baa6b4 and position
layout from RE-004-node115-fee-state-visitors. Four self-remote derives
allow cold out-of-line readers without handwritten serde visitors.
These are reproduction choices. Seven units also matched the main code
but produced four extra unwind padding bytes for 0x524a4c0.

Only new Rust tests execute. They check layout, defaults, all byte values
for all six diagnostics, first-error precedence and MessagePack bin8,
bin16 and bin32 lengths and truncation. The captured image is parsed
statically. To regenerate the comparison files use
`python3 -B "$p/census.py" --write` after building. The packet's
`build_delta` emits one vendored dependency window for risk.

## Results and limits

Both independent builds reproduce all compared records. The untouched
post-ThinLTO STT_FUNC is in bodies.bin. Of 1,704 bytes, 1,604 agree raw.
All 1,592 bytes outside 28 four-byte RELA fields agree. Nine PC32, eleven
PLT32 and eight GOTPCREL displacements each have addend -4. Placing
only these fields gives 1,704/1,704. census.json retains both byte strings,
hashes, differing offsets, source symbols, placements and the negative
build. The checker decodes each operand and follows source references
across objects, including six Expected tables and their +24 relative
method slots, literal data, both panic locations, GOT records and the
_Unwind_Resume PLT jump.

Each checkout must first reproduce identical raw records in builds a
and b. For replay across checkouts, census.py checks the recorded digest,
then consistently renumbers serde_core and rmp-serde disambiguators,
the legacy formatter hash, anonymous data hashes, LLVM suffixes and
symbol indices. Distinct IDs remain distinct. The adjacent map-drop
FDEs may move together relative to their object CIE. Both must point to
the same CIE and remain 20 bytes apart. Every other unwind byte, all
linked records and every relocation operand still compare exactly.
The log prints the hashes of the installed evidence.

Sixteen supporting bodies also match after 46 placements (2,400/2,577
raw). For all 17 bodies the checker places the CIE and FDE pointers,
checks the personality where present and compares the entire records.
The main 72-byte exception table includes ten call sites and three
trailing zero bytes. Both tree drops have matching 16-byte tables.
Only one FDE has the main extent and shape. Controls reject both
one-byte boundary shifts, every single-bit mutation, every destination
shifted by one, six wrong method pointers and changes to the CIE, FDE,
LSDA payload and final padding.

The record name, nested types and source attributes remain inferred.
No equivalence is claimed for the full caller, ordinary map input,
nested quantities, indirect runtime implementations, the complete
fees component or a linked node. Does the ordinary six-key decoder
at 0x4a426f0 independently support the same non-optional timestamp?
