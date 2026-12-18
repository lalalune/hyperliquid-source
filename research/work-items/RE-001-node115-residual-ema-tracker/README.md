# RE-001 #3929 · ReserveAccumulator EMA writers

Exchange, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 783c219106. Can one derived record account for the three unassigned
S3 extents called for the `ema` field?

## Evidence

The [ReserveAccumulator comparison](../RE-008-node115-reserve-accumulator-serialize/README.md)
left its nested value as a stand-in. Its exchange writers load the three
bytes `ema` at 0x616b04 or 0x7c8ae8, call the same string writer used by
the nested record, and call these three full FDEs. Coordinates are ELF VAs,
ends exclusive, code file offsets VA minus 0x1000.

| Target | Key load | Call | Buffer | Raw equal | Outside RELA |
|---|---|---|---|---:|---:|
| 0x2baf7f0–0x2bafa13 | 0x2d22985 | 0x2d229aa | borrowed | 471/547 | 471/471 |
| 0x2baf330–0x2baf7e8 | 0x2d22bce | 0x2d22bf1 | owned | 1125/1208 | 1124/1124 |
| 0x3bf09c0–0x3bf0e78 | 0x420ed4e | 0x420ed71 | owned | 1142/1208 | 1124/1124 |

Additional sequence calls at 0x2244388, 0x225d2d8, 0x22895c8 and 0x41bd798
show reuse. Exchange allocation follows the named field. The defining
module and original Rust type names remain unknown.

The borrowed writer selects map or array length five. It loads doubles
at +0 and +8 before emitting `num` and `denom`, then loads +16 after
`decay_duration`. All three go to 0x25e85a0. For `last_sample_time`
a zero dword at +32 selects nil, otherwise the writer passes the address
and the four bytes `Time` to 0x226f130. The final `n_samples` reads +24
as an unsigned word. The owned writers inline the first three emissions.

## Implementation and comparison

[ema.rs](ema.rs) infers a Duration newtype over f64, an optional chrono
NaiveDateTime wrapper and u64 sample count. Dynamic and Date roots keep the
time adapter shared. Its outline models the observed call boundary. Changing
only `decay_duration: Duration` to `decay_duration: f64` in the probe gave
573 and 1206 bytes. The 3-byte additional instance is excluded.

Two builds agree. [bodies.bin](bodies.bin) stores two intact STT_FUNCs once,
1755 bytes. [comparison.json](comparison.json) records three distinct
placements, 2738/2963 raw bytes, 2719/2719 outside RELA, zero raw-equal
bodies, three qualified. Only four-byte PLT32 calls (13, 18, 18) and PC32
literal operands (6, 3, 3) with addend −4 are masked. All 61 destinations
and literal contents are checked. Swapping owned destination lists,
shifting a start, truncating a byte and flipping bit zero separately at
each byte must fail. FDE bytes from +12 agree exactly, no LSDA. Replay
tolerates compiler symbol suffix and CIE distance changes.

Length, nil and reserve helpers and the second owned string writer agree
outside their relocations. The 417-byte float helper still differs.
Time measures 189 vs 172, borrowed string 1270 vs 1184, first owned string
532 vs 650 and integer writers 1966 vs 658 or 926 vs 901. No helper credit.
Downstream references, complete unwind, data, vtables, original build flags,
behavior and ELF identity remain open. No gate change. Next compare the
time adapter's formatting and error branches.

## Replay

From repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, Rust/Cargo 1.95.0 (rustc 59807616e, LLVM 22.1.2).
The RE-006 orderbook-twap-writers lock supplies stock offline dependencies.
ThinLTO, 16 codegen units, checked overflow, opt-level 3. Static only.

```sh
p=research/work-items/RE-001-node115-residual-ema-tracker
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/i15a work/i15b; do
    bash "$p/build.sh" "$d"
    python3 "$p/check.py" "$d"
done
# Registration after review
python3 "$p/check.py" work/i15a --register
make catalogue
make verify catalogue-check
```
