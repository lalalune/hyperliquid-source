# RE-004 #3908: token freeze switch and user link search

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF VAs, end exclusive.

Two methods of the generic exchange state, three copies each, are equal to the node outside the relocation fields and
have equal unwind programs, call sites included where there are any (4,839 B):

| function | copies | bytes | fields | source |
| --- | --- | ---: | ---: | --- |
| `Exchange::enable_freeze` | `0x2c56a80`, `0x55cb0a0`, `0x55cb3d0` | 816 each | 10 | `harness/l1/src/impl_spot_deploy.rs` |
| `Exchange::leads_to` | `0x2c6e7e0`, `0x55fefd0`, `0x55ff2f0` | 797 each | 3 | `harness/l1/src/exchange.rs` |

One source serves all copies. `leads_to` reads a field behind the layout difference: `0x55fefd0` has the first layout,
the other two have the fields from +0x7c0 on 0xb70 further. `enable_freeze` reads only earlier fields and has one shape.

## Observed behaviour

`enable_freeze(token)`:

1. A token index past the token list is error 0xfa.
2. Token 0, or a token that has a row in the map at +0x510 of the spot state, gives error 0xf9, `genesis already
   happened`. That error is dropped when the token has a row in the flag map with another value than 1.
3. The set at +0x10 of the token becomes an empty set. An earlier set is dropped. A missing token is error 0x101.

`leads_to(user, target)` looks the user up in the map at +0xa18, takes the user at +0xa0 of the row and goes on from
there. It returns true when a row holds `target` and false when a user has no row. It has no step limit.

What the links mean is not known. The name of the first function follows from the set it fills, which the open
function 0x2c58320 checks before it moves a balance.

## Source forms that the bytes needed

- The exchange state has an interior-mutable field somewhere. Without one `&self` is `readonly noalias` and LLVM takes
  the test of the map kind out of the loop.
- The map `get` matches the tree arm first and does its binary search inside the other arm.

## Commands

```
bash research/work-items/RE-004-spot-freeze-and-links/build.sh
python3 -B research/work-items/RE-004-spot-freeze-and-links/census.py
```

rustc 1.95.0, ThinLTO, overflow checks, jemalloc, 16 codegen units. The two builds are identical. The control
`other_kind` tests flag 2 instead of 1 and inverts the user comparison; one and two other bytes then differ.
`census.py` uses the comparator of RE-004-fees-tracker-readers and `offline.log` is its output. No other function has
one of the shapes and all one-byte shifts fail. Nothing here runs the node.

## Limits

- Callees are bound by address and get no credit. The error destructors 0x2c94f00 and 0x5630000 differ because the
  harness lists few error variants, and the tree iterator 0x39094e0 differs too. `offline.log` marks each callee.
- `node/src/other.rs` only keeps collection helpers out of line. It claims nothing about the node.
- The source files are not known. The component follows the owner table, where it is a lead.
- Type and field names are inferences.
