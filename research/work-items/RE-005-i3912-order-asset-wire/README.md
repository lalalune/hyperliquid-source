# RE-005 #3912 · The asset field of OrderWireSerde

Component `action-wire`. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Original ELF virtual addresses, ends exclusive. Static analysis only.

## Evidence

What is the type behind the single byte key `a`? The RE-010 model at
061ef8a056ddf9a15b0b30efd6130d8d4bc069c4 uses u32. In all four writers
the called field helper loads a dword from r8, stores Content tag 3
and builds a newtype with tag 0x13. The nine-byte name is `AssetWire`
at 0x5edf4d and 0x7db4ea. The [comparison](comparison.json) retains
all raw offsets, references, extent mismatches and child hashes.

| OrderAction call | orders field call | Order FDE | a helper | Raw equal |
| --- | --- | --- | --- | ---: |
| 0x2d434b3 | 0x25129af | 0x28926d0..0x2892b7d | 0x25119a0 | 1048/1197 |
| 0x2d43a03 | 0x2510a5f | 0x2893090..0x2893472 | 0x2514470 | 854/994 |
| 0x36add23 | 0x45a667f | 0x3be3a60..0x3be3f0d | 0x45a5a50 | 1059/1197 |
| 0x36ad563 | 0x45a69cf | 0x3be3f10..0x3be42f2 | 0x45a76f0 | 864/994 |

The 871-byte intermediate FDEs 0x2512890 and 0x45a6560 and their
743-byte siblings 0x2510960 and 0x45a68d0 use stride
0x38 for input orders. The two decimal calls target 0x41c57f0.
The eight literal operands give OrderWireSerde then a, b, p, s, r, t, c.
The optional final key has a separate call at offset 759 or 740.
The 994-byte writers call a separate field helper for r at offset 521,
while the 1197-byte ones build it inline. The helper extents and all
eight call edges above are checked directly.

The two cleanup calls per writer (operand offsets 1047 and 1179,
or 847 and 976) reach 0x29322b0 or 0x3d0d230. Both 48-byte FDEs
match the compiled OrderWireSerde drop and foundation anchor 0x3d11330
outside two GOTPCREL fields. The call and tail jump at operand offsets
20 and 42 resolve to 0x64df4a0 in **all three** FDEs. The unique
RELATIVE record there points to 0x635de30 (165 bytes), corresponding
to the compiled _rjem_sdallocx references. The buffers have capacity
words at offsets 0 and 24. This checks two previously unverified
foundation twin destinations without claiming another window, a
unique Rust type for the shared layout or allocator body equivalence.

## Implementation and comparison

[check.py](check.py) stages the pinned RE-010 MIT crate and harness
through [the pair packet](../RE-005-i3912-spot-deploy-pair/check.py).
Only the disposable OrderWireSerde field and construction change, to
`vote_global::AssetWire` and `AssetWire(asset)`. The [driver](driver.rs)
instantiates serde's Content serializer via nested enum payloads and
shares field writers across keys. Its outer types are build inputs
only. The module of the original newtype is unknown.

Two [compiled STT_FUNCs](bodies.bin) cover four disjoint FDEs.
The first two registrations are primary and the second pair explicitly
labels reuse. Zero raw matches, four qualified matches, zero unequal
extents. Raw equality is 3825/4382 bytes. Only four-byte object
relocations with addend -4 are masked.

| Extent | Copies | PC32 / PLT32 / GOTPCREL each | Fixed bytes each | Raw-equal LSDA per writer |
| ---: | ---: | --- | --- | --- |
| 1197 | 2 | 8 / 17 / 13 | 1045/1045 | 96 bytes, 15 sites at 0x23f9e0 and 0x2f6a1c |
| 994 | 2 | 8 / 17 / 11 | 850/850 | 84 bytes, 13 sites at 0x23fa5c and 0x2f6a7c |

Decoded CFI agrees for all 16 rows per function. Both instances share
the same drop helper in the Rust build. Its name alone cannot assign the
error type. [Offline results](offline.log) include two
clean builds, a bare u32 control (1029 and 1042 bytes), wrong-key
rejection and corruption at the entry, asset call and final call.

## Reproduce

From the repository root with Git history, Python 3.12.3, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2). The script runs
Cargo offline and locked with ThinLTO, opt-level 3, overflow checks,
-C save-temps, two dependency codegen units and four for the driver.
Each build uses a fresh directory. Rebuilds ignore only compiler hash
suffixes of symbol names. Neither captured nor compiled executables run.

```sh
P=research/work-items/RE-005-i3912-order-asset-wire
python3 "$P/check.py" --build work/order-a --control work/order-bare
python3 "$P/check.py" --build work/order-b
python3 "$P/check.py" --register
readelf -rW artifacts/node/115/hl-node | grep 00000000064df4a0
python3 tools/byte_window_overlaps.py
make catalogue
make verify catalogue-check
```

## Results and limitations

Six local children per 1197-byte writer agree outside relocation fields, including
the 412-byte AssetWire helper at 0x25119a0 and the 268-byte order-type
helper at 0x45a6bc0. The corresponding alternate helpers differ in
length (321 and 695 bytes). The 447-byte client ID writer rebuilds at
453 bytes in both cases. In the 994-byte pair seven children agree per
writer. The 384-byte asset helper matches 0x2514470, the 233-byte order
type helper matches 0x45a6f20 and the client ID writer is 428 versus
401 bytes. The alternate asset and order type helpers are 294 and
686 bytes. Seven external or GOT destinations per writer
are recorded only. The corresponding parent bodies have different call targets,
so this is a bounded text comparison only. No helper, data, vtable,
whole ELF or full component identity claim. No gate change. Next resolve
the 453 versus 447 byte Option<Cloid> field writer and its boxed content.
