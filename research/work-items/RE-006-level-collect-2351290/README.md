# RE-006 #3915 · Collect level rows on both promotion paths

Orderbook, Linux x86-64 node #115, ELF VAs in `artifacts/node/115/hl-node`.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bb18b2a301, ring build driver at 2381832e63. Static comparison only. Two rust-alloc windows, no
first-party credit or gate request.

## Evidence

The [entry comparison](../RE-006-level-conversion-2343820/README.md)
left two calls unresolved in each promotion. This verifies the first,
at instruction +0x2c (PLT32 operand +0x2d). The caller chain and
complete .eh_frame extents are checked against the pinned ELF.

| Order path | Entry | Promotion | Collector [start, end) | FDE | LSDA |
| --- | --- | --- | --- | --- | --- |
| 0x23ebea0+0x23e1 | 0x2db9e30 | 0x23aee20 | [0x2351290, 0x235169b) | 0x10fb138 | 0x211c0c |
| 0x23f0a80+0x2875 | 0x2db1040 | 0x23b41d0 | [0x2347e70, 0x234827b) | 0x10fa314 | 0x2113c8 |

Each entry promotes on a miss at length 64 or greater. Each collector
loads the count at +0x11 from input +0x18. The shift and scaled add
at +0x18 and +0x1c multiply by 136. The unsigned guard at +0x20..+0x2d
rejects counts above floor(isize::MAX/136), with pointer 8 on the
zero-byte path at +0x5f. The copies include a single-row loop (+0x13d)
and an unrolled group (+0x254, +0x272, +0x290, +0x2ae). This supports
collection of both spans of a ring in logical order. The zero-size
branch need not be reachable through these promotion callers.

## Implementation and comparison

Reuse the MIT [ring probe](../RE-002-node115-alloc-ring-row-units/probe.rs)
and its build function with i64 and O<16>. This models a 136-byte
row whose value drop may unwind. It supplies no evidence for internal
value fields or the behavior of the opaque destructor. The signed key
interpretation comes from the shared search in the entry packet.
Three codegen units reproduce the collector twice. Two give 904 bytes.
The unit count is a probe parameter. No original build graph inferred.

One unlinked Rust symbol, two disjoint 1,035-byte FDEs. Before placement
66 and 65 bytes differ respectively. All 2,070 bytes agree after
S+A-P placement of 17 compiler relocations per body. No masks.
[bodies.bin](bodies.bin) contains the placed builds in table order.
[windows.json](windows.json) retains compiler bytes, source hashes,
portable symbol names, relocation fields, destinations, unwind records
and raw difference offsets. [offline.log](offline.log) includes both
bindings and negative controls.

- GOTPCREL operands use unique RELATIVE slots for allocation, sized
  deallocation and two error handlers. Three references to memcpy
  use its GLOB_DAT slot at 0x64df508. Runtime import contents are open.
- Direct cleanup targets use registered candidates 0x24fa0d0 (deque)
  and 0x2302fb0 (vector). These placements test the observed bindings.
  Twin choice is not independently predicted. The resume stub uses
  the ELF jump slot for _Unwind_Resume.
- Frame programs and exception tables agree. Check relocated PC, CIE,
  LSDA and personality separately as in the entry comparison. The
  verifier rejects a shortened body, changes to the size guard, empty
  pointer and copy widths, each placed field, CFI and LSDA. Arithmetic
  controls cover 0, 1, 64, the inclusive limit and one past it.

## Reproduce

Linux x86-64, rustc 1.95.0, Capstone 5.0.7, pyelftools 0.33.
From the repository root, the verifier invokes rustc with the ring
packet's FLAGS (edition 2024, opt-level 3, overflow checks, v0 symbols,
ThinLTO, x86_64-unknown-linux-gnu, object emission only). No Cargo
dependencies, linked probe or captured execution.

```sh
p=research/work-items/RE-006-level-collect-2351290
python3 -B "$p/verify.py" >work/collect.log
cmp work/collect.log "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --register
make catalogue
make verify catalogue-check
```

Use `--write` for initial comparison output. Next check the two
bulk_push calls at promotion +0xec (0x1d33ec0 and 0x1cf6810). No
transitive cleanup, whole-caller, global data, vtable or ELF identity
claim.

Rebase at 3059dbfeea changed the l1_map.rs input digest. Rebuilding
preserved the comparison and offline log. The shared registrar stopped
on its compact-only serialization check before publishing the two rows.
The packet supplies the index's two-space indentation to that registrar,
preserving its round-trip and overlap checks and compact shard output.

Catalogue generation at 3059dbfeea also failed on the missing
RE-004-i3908-a-perp-amounts/records.json pin. Its existing
assets-a-perp-amounts.json shard references that file. Restored only
the missing index digest from its verified manifest via the shared
registrar. No change to the assets shard, comparison or packet.
