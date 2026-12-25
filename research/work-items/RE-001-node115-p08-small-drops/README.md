# RE-001 node #115: twenty small drop-glue functions (part rust-core-p08)

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result.** Twenty complete `.eh_frame` FDEs (2,972 bytes) equal eighteen compiled `core::ptr::drop_in_place` bodies
outside their 109 relocation fields (2,625 bytes raw-equal; `offline.log`). 63 fields resolve to the same destination
as in the build. 46 fields are calls to `n115_<addr>` stand-in functions, and each of those lands on exactly the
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
| 0x51c8640 | 194 | node-runtime (callers) | node-runtime | `Option<W51c8640>` |
| 0x5b0df60 | 247 | abci (callers) | abci | `Option<Option<E5b0df60>>` |
| 0x50eebd0 | 255 | lead foundation (callers) | foundation | `Vec<S50eebd0>` |

Every window carries `dependency: rust-core`: the code is compiler drop glue, credited to the component whose
caller owns it, not first-party source.

## Observations

- `0x50eebd0` drops a `Vec` of 0x88-byte rows with an index loop: each row starts with an `Option<Vec<_>>` (capacity
  niche at +0, tested with `neg; jo`) of 0x90-byte items whose only owned field is a `String` at +0x20; the rest is
  plain data. Nothing in it unwinds, so it has no landing pad. Its two relocation fields are the jemalloc `sdallocx` GOT slot.

- `0x5b0df60` decodes a capacity niche at `+0` with `cmp MIN+2; ja` first (two outer empty states, from
  `Option<Option<_>>`), then a four-variant enum: four `String`s at `+0`/`+0x20`/`+0x40`/`+0x58`, two empty
  variants, and one with `String`s at `+8`/`+0x20` and two values dropped by `0x5242f10` (a registered
  `BTreeMap` drop; stand-in `n115_5242f10`) at `+0x40`/`+0x58`. A single `Option` gives `cmp MIN+3; je`
  and the bare enum lacks the first test (scratch builds, not logged).
- `0x51c8640` drops an `Option` of a value with its own `Drop` impl (stand-in `n115_51c3960`, the rolling record
  writer's last flush) and one field with drop glue at `+0xb0`; the landing pad drops that field through
  `0x51c6850`, and the probe's compiled `drop_in_place<VC51c8640>` lands there with an equal body. The field is
  tested with `test; js`, which a three-variant enum around the `Vec` gives; `Option<Vec<_>>` gives `cmp MIN; je`,
  `Option<Option<Vec<_>>>` gives `cmp MIN+2; jl`, and wrapping the fields in an inner payload struct moves the
  landing pad to the whole payload (scratch builds, not logged).
- All twenty were uncompared, outside every registered window, and not covered by `xcopy`/`dcopy` entries when written.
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
