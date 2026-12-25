# RE-005 #3912 — What gets buffered in a CancelAction vector?

Component action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline 20fb72a422 plus the lane stack through efe3bb1f1c. Static only.
This packet covers two serde specializations reached through CancelAction.
Both are allocated to action-wire with dependency `vendored-crates`.
There is no first-party byte or full-scope gate claim.

## Observations

These are half-open ELF virtual addresses, with file offset VA minus 0x1000
in this part of .text. Each body spans one complete target FDE.

| Error type inferred from the build | VA | FDE | Raw | Outside RELA | Fields |
|---|---|---|---:|---:|---:|
| serde_json | 0x25089b0–0x2508f85 | 0x111d5b0 | 1376/1493 | 1369/1369 | 31 |
| rmp_serde | 0x250c230–0x250c817 | 0x111da40 | 1394/1511 | 1387/1387 | 31 |

Calls at 0x28c0d99 in 0x28c0b10 and 0x28c1429 in 0x28c1180 reach
0x250d8a0 and 0x250df00 respectively. Both parents reference CancelAction,
UnvalidatedVec, cancels and f. At 0x250d959 and 0x250dfb9 they call the
respective vector writers with the 21-byte name UnvalidatedCollection
(0x5eebc4) in RSI/RDX and the input in RCX. The verifier reads both chains,
the five parent literals and the operands from the pinned image.

Both writers read the count at +16, guard a shift by six against lost bits
and reject byte sizes above 0x7ffffffffffffff8. Count zero skips allocation
and iteration. For nonempty input the pointer comes from +8, with 16 bytes
per element. Each Cancel (0x5f20f0) gets a 160-byte field array. The u32 at
element offset 8 becomes tag 3 inside AssetWire (0x5edf4d) under a
(0x5f14ad). The u64 at offset 0 becomes tag 4 inside Oid (0x5ed6d3) under
o (0x5f14b3). Each inner value is boxed in 64 bytes with a surrounding
newtype tag 0x13. The inferred structure uses 80-byte keyed entries and
64-byte sequence items. Capacity equality reaches the growth calls. Null
allocations branch to error helpers. The two versions use different
registers for the cached allocator pointer and different stack copies.

## Implementation and comparison

[driver.rs](driver.rs) models these names and widths and explicitly
serializes the two fields in order. A private build copy of vendored serde
1.0.229 exposes the Content serializer and instantiates vector pushes in
that crate. No serializer logic in serde is changed. This places both
RawVec growth calls through GOT slots. Omitting the two push functions
gives direct calls and 1491/1509 bytes. The shorter bodies are retained in
[census.json](census.json). The combined build's unlinked bodies also
reproduce separately with only the JSON or only the MessagePack error
type retained. This identifies the specialization even where the linker
folds equivalent cleanup code. Neither buffer is a final encoded message.

The two clean builds agree on the complete records and raw object bytes.
Only four-byte PC32, PLT32 and GOTPCREL fields with addend -4 are masked,
using the actual object RELA records. The verifier checks the linked local
and target operands, including five literals per body, indirect allocator
loads, growth slots 0x64e5f98 and 0x64e5f90, seven direct drops per body
and the _Unwind_Resume PLT import. See the per-field records for offsets,
local symbols, target addresses and hashes. The CIEs agree outside the
personality slot displacement. The FDEs agree outside CIE distance, start
PC and LSDA pointer. Each 104-byte exception table including padding is
equal. Mutating the low bit at every byte either fails comparison or
changes a resolved destination. Truncation, extension and both shorter
controls fail the extent check.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), Cargo 1.95.0, Python 3.12.3 and pyelftools 0.33.
[build.sh](build.sh) uses the existing RE-010-alt-action-deserializers
harness lock (SHA-256 f9a1bc644d84934a88f5525dfab519d6ab5a1072745a780bbb8b9804c8f06655),
offline locked dependencies, optimization 3, overflow checks, four driver
codegen units and ThinLTO. The build settings are experimental. The
executables are parsed statically. Use fresh directories.

```sh
p=research/work-items/RE-005-cancel-content-25089b0
bash "$p/build.sh" work/cancel150c
bash "$p/build.sh" work/cancel150d
python3 -B "$p/census.py" --builds work/cancel150c work/cancel150d | diff -u "$p/offline.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -M intel --start-address=0x25089b0 --stop-address=0x2508f85 artifacts/node/115/hl-node
objdump -d -M intel --start-address=0x250c230 --stop-address=0x250c817 artifacts/node/115/hl-node
```

Add `--write` to the paired comparison to regenerate bodies.bin and
census.json. To register on a base missing the entries run
`python3 -B "$p/register.py"` followed by `make catalogue`.

## Results and limitations

Two of two selected FDEs are relocation-qualified, zero raw equal and
zero unmatched. Totals are 2770/3004 raw and 2756/2756 fixed. See
[offline.log](offline.log). The same build also agrees outside relocation
fields for the Content, sequence and structure drops and three error
helpers, recorded as cross-checks only. Their own destinations and unwind
closure remain open. Both growth callees measure 94 vs 100 bytes, and
malloc measures 178 vs 194. The effects of allocation, the personality
function and global placement remain unverified. No vtable dispatch was
observed in the selected bodies. The outer wrapper and f omission rule in
the driver are hypotheses outside this comparison. Next resolve the
conditional one/two field count in 0x250d8a0 and 0x250df00.
