# RE-001 node #115: seventeen small drop-glue functions (part rust-core-p08)

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** Seventeen complete `.eh_frame` FDEs (2,276 bytes) equal fifteen compiled `core::ptr::drop_in_place` bodies
outside their 91 relocation fields (1,993 bytes raw-equal; `offline.log`). 49 fields resolve to the same destination
as in the build. 42 fields are calls to `n115_<addr>` stand-in functions, and each of those lands on exactly the
node address its name gives. The stand-ins are opaque leaves, so the callees themselves are not compared here.
The probe types are layout stand-ins: labels describe the layout, not the node type names.

| start | bytes | owner (owners.tsv) | window component | probe type |
|---|---|---|---|---|
| 0x5958a60 | 98 | lead assets | assets | `InPlace72` |
| 0x59474d0 | 122 | lead orderbook | orderbook | `S59474d0` |
| 0x5958e60 | 132 | unknown | foundation | `InPlaceV` |
| 0x5a546c0 | 111 | lead node-runtime | node-runtime | `S5a546c0` |
| 0x5a59a70 | 111 | lead node-runtime | node-runtime | `S5a59a70` |
| 0x5a5b250 | 129 | lead node-runtime | node-runtime | `S5a5b250` |
| 0x5b0e280 | 136 | lead assets | assets | `S5b0e280` |
| 0x56419c0 | 150 | lead transport | transport | `S56419c0` |
| 0x5bcf010 | 107 | lead sysroot:core | foundation | `S5bcf010` |
| 0x5bd4dc0 | 107 | unknown | foundation | `S5bcf010` (same body as 0x5bcf010) |
| 0x5638ef0 | 119 | lead evm | evm | `S5638ef0` |
| 0x50efeb0 | 129 | lead foundation | foundation | `S50efeb0` |
| 0x5b134c0 | 157 | lead sysroot:core | foundation | `S5b134c0` |
| 0x5628d20 | 169 | unknown | foundation | `S5628d20` |
| 0x5949550 | 172 | unknown | foundation | `IPD72` |
| 0x5b1f550 | 171 | lead exchange | exchange | `S5b1f550` (one of the two builds) |
| 0x230c2b0 | 156 | lead exchange | exchange | `S5b1f550` (the other build) |

Every window carries `dependency: rust-core`: the code is compiler drop glue, credited to the component whose
caller owns it, not first-party source.

## Observations

- All seventeen were uncompared, outside every registered window, and not covered by `xcopy`/`dcopy` entries when written.
- `0x5bcf010` and `0x5bd4dc0` are byte-identical apart from relocations; one compiled body covers both.
- The Arc release before calling `0x5a8c0f0` has no landing pad in #115; an `extern "C"` declaration (nounwind)
  reproduces that. In `0x56419c0` the Arc slow path does unwind, so a Rust stand-in is used.
- `0x5949550` is the shape of std in-place-collect cleanup (`ptr`, `len`, source capacity): it drops `len` items and
  frees `capacity * 72` bytes, also on unwind; the probe writes that guard out by hand.
- `0x5b1f550` (171 B) and `0x230c2b0` (156 B) are the two bodies one probe type gives in the two codegen-unit builds (1 and 16). The field at
  `+0x10` is tested with `cmp MIN+2; jl` in #115: an `Option` of a `String`-or-empty enum gives that test; a
  three-variant enum, `Option<Option<String>>` and a nested enum give `test; js` instead (scratch builds, not logged).

## Change

`probe/main.rs` is the `RE-001-node115-p08-vec-item-drop` probe plus the types above in the `keep!` list.
`tools/packet.py` differs from that copy in two ways: `packet.json` may set a component per start (`components`), and
among equally good probe symbols for one start it prefers the one whose stand-ins name that exact callee.

## Build devices (not claims about the node)

- A niche field placed first in a `repr(C)` payload puts the niche at offset 0, as the node tests it.
- A `repr(C)` pair keeps the drop order of two fields; `unchecked_mul` removes the overflow pad of a capacity product.
- Two `pv!` stand-ins on one source line get the same `line!()` and fold; they are on separate lines.

## Unknowns

- Node type names and the full field lists; only the dropped fields and their offsets are fixed by the bytes.
- The callee functions behind the 25 stand-in fields.

## Reproduce

From the repository root, rustc 1.95.0:

    p=research/work-items/RE-001-node115-p08-small-drops
    bash $p/build.sh SCRATCH
    python3 -B $p/tools/packet.py $p --rebuild --objects SCRATCH/objects
    python3 -B $p/tools/packet.py $p --check

`--write --lib <sysroot libcore rlib>` instead of `--rebuild` registers the windows (libcore resolves
`core::panicking::panic_in_cleanup`). `offline.log` is the raw output of a clean run.
