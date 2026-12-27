# RE-006 #3915 · The six perp order placement closures match

Components `exchange`, `dex-registry` and `orderbook` (issues 3919, 3920, 3915), Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [earlier packet](../RE-006-node115-orderbook-perp-place-closures/) rebuilt all six at their exact
size with two differences in each. This packet closes both.

| FDE | Component | Bytes | Raw-equal | Relocation bytes | Differing outside |
|---|---|---:|---:|---:|---:|
| `0x2c3cf30..0x2c3d2d8` | exchange | 936 | 868 | 72 in 18 fields | 0 of 864 |
| `0x5598040..0x55983e8` | dex-registry | 936 | 879 | 72 in 18 fields | 0 of 864 |
| `0x559cd60..0x559d108` | dex-registry | 936 | 879 | 72 in 18 fields | 0 of 864 |
| `0x2c3cb80..0x2c3cf30` | exchange | 944 | 875 | 72 in 18 fields | 0 of 872 |
| `0x559c760..0x559cb10` | orderbook | 944 | 887 | 72 in 18 fields | 0 of 872 |
| `0x559d110..0x559d4c0` | dex-registry | 944 | 889 | 72 in 18 fields | 0 of 872 |

What the functions do is described in the earlier packet. The two with `0x559cd..` and `0x559d1..`
read the dex list at `+0x4630`, the others at `+0x3ac0`.

## The two differences

1. **`movups` for the last 0x30 result bytes, `movaps` at `+0x10`.** The closure builds the
   16-aligned error and converts it with `match` into an 8-aligned one of the same tags. The counter
   wrapper puts that result into a 16-aligned answer enum. The conversion must be inlined late, by
   thin LTO: with `#[inline]` the store at `+0x10` becomes `movups`. In the harness this needs a
   second owner of the error, so that its drop stays out of line, as it is in the node.
2. **The `asset + 100_000` block after `ret`, before the two panics.** The wire asset id is not
   marked cold. It is `checked_add(100_000)` followed by a range test and a limit test. LLVM merges
   the weighted overflow test with the two plain tests into `asset <= 99_899_999` with weights
   6004:2000, and that ratio gives the order.

The 944-byte form returns `Result<answer, error>`. Its `Ok` tag is a separate 16-byte word only if
the inner error has the size of the 16-aligned one (0x70).

The exact spelling of the range and limit tests is not unique: several of the 182 spellings tried in
place give the same bytes. Names, types and the reason for the conversion are inferred.

## Method and limits

`python3 -B check.py --rebuild` compiles [harness](harness/) (rustc 1.95.0, opt-level 3, overflow
checks, 256 codegen units, PIE, thin LTO inside the crate, no packages) and compares the objects of
the library with the six functions. `placed.bin` holds the object bodies with each relocation field
filled with its destination read from #115; every destination is checked first and listed in
`records.json`. Output: [offline.log](offline.log).

Operands (18 in each function):

- Named by registry rows or symbol: `Option` and `Result` `unwrap_failed`, `panic_in_cleanup`,
  `_Unwind_Resume`. The `Result::unwrap()` message is equal.
- Named stand-ins with the observed signature only: insert (`0x23ea310`, `0x58fc770`, `0x5900070`)
  and flush (`0x2419810`, `0x593a7a0`, `0x593b2f0`).
- Different bodies: the drops of the error (`0x42320d0`, two uses, 842 bytes, 570 here: fewer
  variants modelled), of the result, of the two event vectors and of the second argument. The drops
  of the result and of the argument differ from the harness only in the allocator call: the node passes
  flags 0, the harness an alignment.
- The two event vectors have elements of 0x2b8 bytes. In the node both drops have equal code and call the
  same element drop (`0x22fcdc0`, or `0x5b0cb20` in the `0x55..` functions), so they may be one type.
  The harness has two types, but LLVM merges their drops into one function. That function has the same
  steps in 211 bytes against 194: it keeps the address of the element drop in a register, and frees
  with an alignment.
- Panic locations: `l1/src/books.rs:19:47` and `l1/src/dex_registry/perp_dex.rs:34:33` in the node.
  The harness writes the closures with a macro, so both are its call site.
- The `Debug` table of the error has equal size and alignment words; its two pointers are the error
  drop and a stand-in for `0x46ef6d0`.

The unwind record (range, frame program, personality, call-site and action tables) of every
function is equal too, measured with `tools/unwind_compare_115.py`.

The library is compiled with `relocation-model=pie`. With the default `pic` of a library the bodies
are two bytes longer.

Not shown: the callees, and the whole executable.
No node was run and no network was used.
