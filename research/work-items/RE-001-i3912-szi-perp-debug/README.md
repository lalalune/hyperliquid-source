# RE-001 · issue 3912 · Debug text of a signed perp size, Szi(value, Perp)

Linux x86-64 hl-node 115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses. Static analysis only; the node was read, never run.

## Result

One function, `0x42167b0..0x4216874` (196 bytes), matches a compiled body
outside its 9 relocation fields: 160/160 non-relocation bytes equal, 161/196
raw-equal, not raw-equal in full. Newly registered under component `assets`
(the `Szi` signed size type belongs to the assets crate). It was on the
action-wire-p03 part list only by address proximity.

## Observations

- The function is reached through a vtable slot at `0x648ce60` after a
  (drop 0, size 8, align 8) header: a `Debug::fmt` method for an 8-byte value.
- It writes the literal `Szi` (3 bytes at `0x7c8b60`) and the value with
  i64 Display (GOT `0x64e0bc8`) through template `0x433a2e`, then the static
  string record `0x6483fa0` (pointer to `Perp` at `0x45a0d0`, length 4) through
  template `0x43df9a`, then `)` at `0x7c8b5f` by `write_str` at vtable +0x18.
- The body equals the registered `Ntli(value, Perp)` formatter at `0x46a69d0`
  (RE-004-i3908-p02a-small-readers) except for the literal length (3 vs 4).

## Reconstruction

[szi.rs](szi.rs) is that packet's `PerpNtli` Debug impl with the name `Szi`.
[replay.py](replay.py) compiles it with rustc 1.95.0 (`-O --edition=2024
-Coverflow-checks=yes -Clto=thin -Ccodegen-units=16`, the flags of
RE-001-node115-market-quantity-debug), checks every relocation against its node
destination (literal bytes, GOT slot values, the KIND record), the vtable slot
and the FDE extent, and checks that each of 197 one-byte mutations of the node
body is rejected.

## Reproduce

```sh
d=research/work-items/RE-001-i3912-szi-perp-debug
python3 $d/replay.py --check "${TMPDIR:-/tmp}/szi-replay" | diff - $d/offline.log
(cd $d && sha256sum -c MANIFEST.sha256)
```

## Unknowns

The original type name and generic form (for example `Szi<Perp>` with a market
parameter, as in the Px/Sz packet) are not established; only the emitted code is.
