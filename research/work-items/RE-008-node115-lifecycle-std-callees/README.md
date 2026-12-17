# RE-008: node #115 std call targets (VecDeque::remove x2, drop glue x2) called from `c_staking_validator_lifecycle`

- Component: call targets of the `staking` lifecycle function (issue #3928, identity gate); attributed in the
  byte registry as `foundation` / dependency `rust-alloc` (the two removes) and `rust-core` (drop glues), like neighbouring std windows.
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observations (extents, caller edges, byte match, resolved relocations); inference (element
  types are layout-equivalent stand-ins only).
- Progress: no gate change. Four relocation-qualified windows registered (none raw-equal).

## Reproduce

```sh
PYTHONDONTWRITEBYTECODE=1 python3 research/work-items/RE-008-node115-lifecycle-std-callees/verify.py
(cd research/work-items/RE-008-node115-lifecycle-std-callees && sha256sum -c MANIFEST.sha256)
```

`verify.py` authenticates the ELF digest, checks each FDE extent (no LSDA) and that the start is a direct
call target inside `c_staking_validator_lifecycle` (`0x3c3d480..0x3c3f412`), compiles `candidate.rs` with
`rustc 1.95.0 --edition=2021 --crate-type=rlib -C opt-level=3 -C overflow-checks=yes --emit=obj`, requires
0 differences outside relocation fields, resolves each relocation field in the target body and checks the
`None` niche store. Its output is `verify-output.json`; `--write` regenerates `source-*.hex` and `records.json`. GOT slots are checked against `.rela.dyn`.

## Observations

| Window | Bytes | Caller site | Element | `None` encoding | Relocation | Resolves to |
| --- | ---: | --- | --- | --- | --- | --- |
| `0x4562190..0x456226a` | 218 | `0x3c3e5d7` | 48 B, align 8 | `movb $2` at +0x2c (bool niche) | PLT32 `wrap_copy` | `0x4575f60` |
| `0x4562050..0x4562184` | 308 | `0x3c3e2b9` | 112 B, align 8 | `0x8000000000000000` at +0x18 (capacity niche) | PLT32 `wrap_copy` | `0x4577ce0` |
| `0x3d11330..0x3d11360` | 48 | six sites, `0x3c3e9cd` .. `0x3c3f403` | two owned byte buffers at +0x00 and +0x18 | n/a (drop glue) | 2 x GOTPCREL `_rjem_sdallocx` | GOT `0x64df4a0`, RELATIVE `0x635de30` (registered `_rjem_sdallocx` window) |
| `0x3934a00..0x3934ae9` | 233 | one site | `BTreeSet` of 88-byte keys owning byte buffers at +0x00 and +0x18 | n/a (drop glue) | 2 x PLT32 `dying_next`, 1 x GOTPCREL `_rjem_sdallocx` | `0x39089d0` (registered `node115-w20-sysroot-mono-39089d0`), GOT `0x64df4a0` |

Both bodies are std `VecDeque::remove(&mut self, index) -> Option<T>`: bounds test against `len`, physical
index wrap, element copy to the stack, the shorter-side `wrap_copy`, `head`/`len` update. Both
`wrap_copy` targets are already registered windows (`node115-w20-unattributed-b-4575f60`,
`node115-w20-unattributed-b-4577ce0`).

## Drop glue `0x3d11330`

The body tests each capacity word (+0x00, +0x18) and frees the matching pointer (+0x08, +0x20) with
`_rjem_sdallocx(ptr, cap, 0)`, the second as a tail call. It is reproduced by the out-of-line
`drop_in_place::<BufferPair>` with a tikv-jemallocator-shaped `GlobalAlloc` stand-in (comparison ABI
only: it declares the two jemalloc imports and is never linked or run; this is the only `unsafe` in
`candidate.rs`). The same 48 bytes (modulo the GOT fields) occur as 119 FDE bodies in `.text`, 17 of
which were already registered under other owners; this packet registers only the copy that the staking
lifecycle function calls, and makes no claim about which source type it drops.
## Drop glue `0x3934a00`

`drop_in_place::<BTreeSet<SetKey88>>`: the map is moved into an `IntoIter` (front and back handles built
from root, height and length), then `dying_next` is called until it returns none, freeing the two byte
buffers of each 88-byte key (stride `0x58`, keys at leaf +8) through `_rjem_sdallocx` loaded once into
`r15`. Only the key layout (88 bytes, align 8, owned buffers at +0x00 and +0x18, rest needs no drop) is
claimed; the set element type in the node source is unknown.

## Inferences and unknowns

- The element types in `candidate.rs` (`Row48`, `Row112`) reproduce size, alignment and the niche offset
  and value only. `Row112` was found by a field-shape search (plain `struct`, no `repr`): a `repr(C)`
  stand-in with the same niche offset changes register allocation, and 16-aligned stand-ins give `movaps`
  where the target has `movups`. The original staking row types are unknown.
- Not compared: CFI instruction bytes of the four FDEs.
