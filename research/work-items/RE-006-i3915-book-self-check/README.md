# RE-006 #3915 · The self-check of a book matches

Component `orderbook`, Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison only.

| FDE | Bytes | Raw-equal | Relocation bytes | Differing outside |
|---|---:|---:|---:|---:|
| `0x58e74c0..0x58e8968` | 5,288 | 5,131 | 180 in 45 fields | 0 of 5,108 |
| `0x58e8970..0x58e9e18` | 5,288 | 5,130 | 180 in 45 fields | 0 of 5,108 |

The two are copies of one function. They differ only in six callees that also exist twice (best
price, index run, top orders, three `Debug` functions), and one source matches both.
[RE-006-i3915-crossed](../RE-006-i3915-crossed/) described the behavior; this packet rebuilds the body.

## What the function does

`check(&self, enabled)` returns at once unless enabled. Then:

1. Best prices of both sides; if both exist and bid >= ask it panics with
   `book is crossed book=.. bbo=.. top_orders=..` (`l1/src/book/book/mod.rs:1153:17`).
2. For every order in the index (parallel run) and for every other order of every user, the linked
   order numbers (`b`, `a`, children) are looked up in the book and then among the orders of the user.
   The answers are not used.
3. The sizes of all live orders are added up, then those of each level of both sides, following the
   queue. The sums are not used; what remains is the overflow report and the test that a price is not
   negative (`l1/src/book/level.rs:32:54`).
4. The level self-check `0x518f240` runs for every level, bids first.

## What decided the bytes

- The best prices pass through an array `map` before they become a pair. Without it LLVM knows both
  words are initialized and drops the test of the bid.
- The link check takes the address of the user by reference, the lookup takes it by value. Passing it
  by value twice removes the lifetime of the loop variable and costs 16 bytes of stack.
- The total of the slab is a method of its own; as a loop in the caller, `&self.slab` is computed too early.
- The slab reference and the asset are read before the four level loops, in this order.
- The slab iterator is a `for` over `Enumerate` (panic location `enumerate.rs:82:9`). With `filter_map`
  the code is the same, but the location is `enumerate.rs:120:17`.
- The failing price conversion is marked cold; otherwise its panic block stands after the bounds check.

The spelling is not unique: several forms of the comparison give the same bytes. Field and type names
are inferred. Why the results of steps 2 to 4 are unused is not known.

## Method and limits

`python3 -B check.py --rebuild` compiles [harness](harness/) (rustc 1.95.0, opt-level 3, overflow
checks, 16 codegen units with the default thin LTO between them, executable crate, no packages, no
linking) and compares the object of `Book::check` with both functions. `placed.bin` holds the object
body with each relocation field filled with its destination read from #115; every destination is
checked and listed in `records.json`. Output: [offline.log](offline.log).

Operands (45 fields in each function):

- Equal bodies: the two ring searches `0x57f7bd0` and `0x57fbf50` (standard library `binary_search_by`,
  which the harness reaches through a jump).
- Same standard library function, other code: `btree_map::Iter::next` at `0x5135280`, `0x513dd30` and
  `0x5138500` (32 bytes longer in the node).
- Stand-ins with the observed signature: best price (`0x50eb430`, `0x50eb690`), index run (`0x5b5bde0`,
  `0x5b5bc90`), index lookup `0x4ef4010`, top orders (`0x50eae70`, `0x50eadd0`), level self-check
  `0x518f240`, overflow report `0x4524e40`, `Debug` of the book (`0x59404e0`, `0x5941250`) and of the
  two-sided map (`0x5100b30`, `0x5100ae0`). These functions have registry rows of their own.
- `Debug` of the price pair (`0x4e00690`, `0x4e00860`) is the standard library form for a pair of
  optional prices; its body was not compared.
- Drop of the two top orders `0x59474d0`: same two vectors per order, 169 bytes here against 122 (the
  node calls jemalloc directly).
- Panic locations: `level.rs:32:54` and `enumerate.rs:82:9` have equal positions. The node has
  `l1/src/qtys/mod.rs:831:1`, `l1/src/book/book/mod.rs:1153:17` and `indexmap/src/map.rs:762:26` where
  the harness has positions of its own files.
- Equal text: the panic message and the `Result::unwrap()` message.
- The `Debug` table of the conversion error has equal size and alignment words; its function pointer
  `0x51322d0` is the core `Debug` of `TryFromIntError`.
- By name: `memcmp`, `_Unwind_Resume` and four core panic functions.

The unwind records are equal too (range, frame program, personality, call-site and action tables), measured
with `tools/unwind_compare_115.py`; the harness object pads the frame program by four more no-ops.

Not shown: the callees, and the whole executable. No node was run and no network was used.
