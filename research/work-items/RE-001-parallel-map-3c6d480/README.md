# RE-001 #3906 · Eight parallel L1Map collectors at 0x3c6d480 through 0x3c6df60

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison against the capture in `artifacts/node/115/hl-node`.
Reference 69aba72f08. The [parallel dedup probe](../RE-001-i3912-l1map-par-dedup/)
reproduced deduplication but emitted 391 bytes for a 389-byte collector.
Can the [nested collector](../RE-001-parallel-nested-3c6e0e0/) model
explain the eight preceding complete collector functions, including their
different unwind paths?

## Registration

The flag and deficit rows are cross-checks against
[map-builder22](../RE-001-i3906-map-builder22/) and
[risk-deficit-rows](../RE-007-node115-risk-deficit-rows/).
Only the six intervening FDEs enter the delta (2,105/2,324 raw,
2,072/2,072 outside 63 fields). Run `python3 -B "$p/register.py"`
and `make catalogue` for registration. The census retains the original
eight records so relocation pointers still refer to their original indices.

## Observations

All coordinates below are ELF virtual addresses. Ends are exclusive.
The site column is the direct call in the named caller. [census.py](census.py)
decodes each call from the caller's FDE start, checks each callee's FDE
against its STT_FUNC and follows all call operands in order.

| Case | Caller | Site | Collector | FDE | Row bytes | Raw equal | Outside fields | LSDA bytes |
|---|---|---|---|---|---:|---:|---:|---:|
| flag | 0x3698ee0 | 0x369901b | 0x3c6d480..0x3c6d61c | 0x1247410 | 22 | 384/412 | 380/380 | 32 |
| tree | 0x446c200 | 0x446d87c | 0x3c6d620..0x3c6d7a5 | 0x1247444 | 40 | 344/389 | 337/337 | 64 |
| spot | 0x3bf6520 | 0x3bf6560 | 0x3c6d7b0..0x3c6d93a | 0x1247478 | 20 | 366/394 | 362/362 | 32 |
| funding | 0x44770f0 | 0x4477171 | 0x3c6d940..0x3c6dabb | 0x12474ac | 104 | 334/379 | 327/327 | 56 |
| pair | 0x3bf2be0 | 0x3bf2f7b | 0x3c6dac0..0x3c6dc3b | 0x12474dc | 64 | 334/379 | 327/327 | 60 |
| rank | 0x44dcd90 | 0x44dce06 | 0x3c6dc40..0x3c6ddc5 | 0x124750c | 56 | 361/389 | 357/357 | 32 |
| words | 0x3bf4430 | 0x3bf467e | 0x3c6ddd0..0x3c6df5a | 0x1247540 | 40 | 366/394 | 362/362 | 32 |
| deficit | 0x4479a20 | 0x4479be8 | 0x3c6df60..0x3c6e0df | 0x1247574 | 48 | 338/383 | 331/331 | 56 |

The first call receives a zero-length vector and a copied iterator
(48 bytes for flag, 40 for tree, 24 for the others). All eight compare
the count with 2 and 21. Counts 0 and 1 skip sorting, 2 through 20
select insertion sort and 21 or more select a GOT call. For rank those
comparisons are at 0x3c6dca8 and 0x3c6dd49. The deduplicated count at
0x3c6dccb selects deque storage through 64 rows, then tree storage.
The latter path scales by 56, calls 0x3889e10 and sets bit 63 in the
first word. For flag the two LEAs and adds at 0x3c6d51a..0x3c6d528
compute base + (1 + 1 + 4 * 5) * count.

## Implementation and controls

[lib.rs](lib.rs) models an unindexed Rayon FilterMap, stable key sort,
swap on duplicate to retain the last value, then an inline pack function.
Each producer models the iterator size only. The value types and case
names are hypotheses. Seven probes use a 20-byte key. The tree probe
uses a word and a boolean with an owned BTreeMap, based on the word
and byte comparisons in 0x3d98e30 and the tree walk at 0x392ffe0.
The two 40-byte row collectors have different destructor behavior.
Neither the original Rust declarations nor the input filters are established.

At 0x3c6dac0, using a plain Vec in place of Option<Vec> with the
same two trailing words gives a 379-byte control. Its cleanup uses
a direct _Unwind_Resume call instead of the indirect panic_in_cleanup
through 0x64df4c0 at 0x3c6dc05. Four bytes at offsets 323..326 differ
outside the control's own fields. The optional model also reproduces
0x3d99c40 outside fields, including the doubled-capacity zero test at
0x3d99d32 and the release scaled by 16. This distinguishes two plausible
equal-size models without proving the exact source type.

Both builds reproduce eight distinct unlinked bodies. Zero are raw
identical, eight agree outside 84 actual four-byte PLT32 or GOTPCREL
fields with addend -4. Totals are 2827/3119 raw and 2783/2783 outside
fields. Each field must be a call operand with its recorded destination.
The check resolves the GOT relative addends, personality and resume stub.
CIE and CFI agree allowing placement and trailing alignment nops. All
eight LSDAs agree byte for byte. Checks reject a bit flip at every byte,
short and long bodies, both one-byte shifts and substitution of each
sort function for its slot. [census.json](census.json) preserves input
bytes, symbols, fields, destinations, helper measurements and unwind
records. [bodies.bin](bodies.bin) contains the unlinked collectors.

A second flag model changes the two value bytes to a pair of booleans.
Both reproduce the same 412-byte collector and LSDA. Their tree helper
distinguishes them. At 0x3881c40 the byte array misses offsets 164 and
165 outside fields. Its store at +0xa1 is `c6 44 24 60 02` (2 at
rsp+0x60). The boolean pair reproduces `c6 44 24 74 03` at 0x3881ce1
(3 at rsp+0x74) and agrees outside all fields, consistent
with the existing node115-rsc-3881c40 comparison. This supports a
validity constraint on the value. No second collector or helper credit.

## Limits

The primary eight builds’ 60 supporting helper comparisons give five raw matches, 29 more
equal outside their own relocation fields, 25 extent misses and one
equal-size miss (0x3881c40, two unmasked bytes of 389). All eight
dedups and insertion sorts agree outside fields. No helper is registered
here. This avoids recounting existing dedup windows including 10495768b6.
Helper referents beyond the first level, exact Rayon producers, external
runtime implementations, data, vtables and final linked layout remain
open. No gate change. Next test whether the actual funding producer
reproduces the parallel extension at 0x3d9cb20.

## Reproduce

Run in the repository root with fresh output names. [build.sh](build.sh)
builds locked offline Rayon 1.10.0 and uses rustc 1.95.0 with checked
overflow, ThinLTO on the driver, the existing jemalloc shim and a no-op
linker. Both flag variants, funding and the plain control use 16 codegen units, the
other cases use eight. These are sufficient conditions for the probes.
The original flags are unknown. Neither the node nor a probe runs.
[offline.log](offline.log) contains the version, hash and comparison output.

```sh
p=research/work-items/RE-001-parallel-map-3c6d480
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash "$p/build.sh" par89e
bash "$p/build.sh" par89f
rustc +1.95.0 -Vv
cargo +1.95.0 -V
sha256sum "$p"/{lib.rs,driver.rs,build.sh,census.py} research/work-items/RE-001-i3912-l1map-par-dedup/probe/Cargo.{toml,lock} research/work-items/RE-001-node115-l1map-sampler/jem.rs
python3 -B "$p/census.py" work/par89e work/par89f
objdump -d -Mintel --start-address=0x3c6d480 --stop-address=0x3c6e0e0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3881c40 --stop-address=0x3881dc5 artifacts/node/115/hl-node
objdump -d -Mintel work/par89e/{flag,bools}/driver.state*rcgu.o | grep -E ' +a1:[[:space:]]+c6 44 24'
python3 -m pytest -q tests/test_register_census_delta.py
python3 -B tools/byte_window_overlaps.py
make verify catalogue-check
```
