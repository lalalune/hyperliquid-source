# RE-006 · Node #115 per-user open-order count decrement (four copies, equal outside relocation fields)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Issue #3929 (serialization part list p01). Component orderbook (lead, see Owner).

## Result

| Function | Extent | Bytes | Unmasked bytes that differ | Relocation fields | Bound |
| --- | --- | ---: | ---: | ---: | ---: |
| note_a1 (base +0x968, Kind::B) | 0x5913430..0x591367a | 586 | 0 | 14 | 10 |
| note_b0 (base +0x14d8, Kind::A) | 0x5913680..0x59138c7 | 583 | 0 | 14 | 10 |
| note_a0 (base +0x968, Kind::A) | 0x59138d0..0x5913b17 | 583 | 0 | 14 | 10 |
| note_b1 (base +0x14d8, Kind::B) | 0x5913b20..0x5913d6a | 586 | 0 | 14 | 10 |

All four rebuilt functions have the target length and equal #115 at every byte outside the four-byte
relocation fields. "Bound" counts fields whose destination in #115 is the start of a registered window
of the named callee. The rest are the two panic messages and two panic Locations (base/src/l1_map/entry.rs
60:13 and 64:17 in #115); the rebuild's Locations name src/node115-base/src/l1_map.rs, so they are left
unbound and are not claimed equal. Unwind data is not compared here.

## What the code does (inference from the target bytes and the rebuild)

One generic body, fn(&mut Outer, user: 20-byte address by value, value: u64, kind: u64), for two
halves of the outer state (+0x968 and +0x14d8) and two constructors of the BTreeSet key (Kind::A, Kind::B):

1. users: IndexMap of address to UserStats, entry(user).or_default(); the open counter (+0x20) is
   decremented when it is not zero.
2. If kind == 10: the total (+0x100 of the half) is decremented when it is not zero, then
   open_count: L1Map of address to u64, entry(user); an occupied value of 0 or 1 is removed
   (remove_entry), a larger one is decremented in place.
3. by_user: L1Map of address to BTreeSet of Kind, entry(user).or_default().insert(Kind::X(value)).

UserStats (0x40 bytes, default value from the or_default callee 0x582c250) and Kind are stand-ins;
the real type names are not known.

## Source shapes the bytes need (src/main.rs)

These come from trial builds that are not part of offline.log (the log covers the final source and
one control); they explain the final source and are not separate evidence.

- The count update is an `if let Entry::Occupied(mut e) = counts.entry(user)` in tail position of the
  `if kind == 10` block and matches e.get().checked_sub(1) with separate None and Some(0) arms that both call remove_entry. Two
  remove_entry call sites, later tail-merged by LLVM, give the stack-slot order of #115.
- The borrow of open_count is taken before the total is decremented. This places
  lea rsi,[r15+0xa38] before the total test, as in #115.
- user is copied for the L1Map entry call (mov rdx,rsp). The copy only survives when L1Map::entry
  is not imported into the codegen unit of the caller.

## How the last 12 bytes closed

The first version of this packet had the right lengths but loaded the VecDeque buffer pointer after the
cmovae in the store path (+0x1b4..+0x1c0) where #115 loads it before the compare. Two source changes close it:

1. Edition 2021, and the L1Map entry match as the tail expression of the `if kind == 10` block. In edition
   2021 a temporary in tail position lives until the end of the enclosing statement, so the StorageDead of
   the Entry (llvm.lifetime.end) is emitted after the `if`, not in the block that follows the store. That
   marker alone decides the order: in a diagnostic run, lowering the optimized IR of the old source with the
   LLVM of rustc 1.95.0 gave the #115 order when this one marker was removed or moved behind the `if`, and
   no other marker, metadata kind or flag had an effect. Edited IR was used only to find the cause; no
   byte in rebuilt.bin comes from it.
2. The total is decremented with `if let Some(n) = total.checked_sub(1)`. With `if total > 0 { total -= 1 }`
   the decrement block sits between the Entry tag test and its successor and the test becomes
   `cmp byte [..], 0; je` instead of #115's `cmp dword [..], 1; jne` (3 bytes).

Control (offline.log): the same source with edition 2024 has the old 12 differing bytes again in all four
functions. Inference: the crate that holds this function in the node is compiled with edition 2021 (or an
older one), at least where this expression is written.

## Build

rustc 1.95.0 (cargo +1.95.0), release, opt-level 3, thin LTO, codegen-units 6, overflow checks,
not incremental, tikv-jemallocator 0.6.0. indexmap 2.7.1, hashbrown 0.15.2 and chrono 0.4.38 come
from the vendored copies under src/, L1Map from src/node115-base. build.sh OUT_DIR [CGUS] builds the
bin (never run), EDITION=2024 build.sh OUT_DIR builds the edition control; compare.py --generate, --object and
--sizes read the .rcgu.o objects, --verify rechecks the stored bodies and --corrupt flips one bit at every
unmasked byte.

Build devices, not node code: the modules m0..m29, the fill functions and the black_box dispatch in
main only give the crate a codegen-unit layout in which L1Map::entry and BTreeSet::insert sit in
other units, as they do in #115. The company functions keep IndexMap hash and find out of line.
Control (offline.log): the same source with codegen-units 3 gives 1021 B and 1005 B functions
instead of 586 B and 583 B.

rustc 1.97.1 gives different code for this source; only rustc 1.95.0 results are used here.

## Owner

owners.tsv lists the four as lead component:foundation (rule inlined-location: they inline L1Map
code whose panic Locations are in the foundation crate, base/src/l1_map/entry.rs lines 60 and 64).
The direct callers are 0x58e1400 and 0x58e1f40 (owners.tsv lead orderbook) and 0x58e2a80, 0x58e36c0,
0x58ef750 and 0x58f1c20 (lead dex-registry), in an address range of registered orderbook code. The
windows are registered under orderbook as the best-supported owner; this is a lead, not a proof.

## Unknowns

- The real type and field names.

## Files

src/main.rs, Cargo.toml, Cargo.lock (probe), build.sh, compare.py, rebuilt.bin (the four compiled
bodies, no field filled from the target), comparison.json, offline.log (commands and outputs).
