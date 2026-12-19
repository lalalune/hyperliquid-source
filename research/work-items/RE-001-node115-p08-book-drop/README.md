# RE-001 node #115: drop glue of the order book `Book<M>` (part rust-core-p08)

Issue #11390. Node #115 only, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

**Result (partial: representative type).** Two complete `.eh_frame` FDEs of 554 bytes, `0x5b0baa0` and `0x5b28a00`,
equal one compiled body outside its relocation fields (`windows.json`, 974 of 1,108 bytes raw-equal). One direct
callee of each window differs from the node, so the windows are registered as a layout-equivalent representative type.

| Window | Called from | Differing callee |
| --- | --- | --- |
| `0x5b0baa0` | `0x4827e70` (fam-a `Exchange` reader), `0x4836ba0`, `0x484ffc0` | `0x52472e0`, tree drop, 194 bytes in the node, 203 in the build |
| `0x5b28a00` | `0x480d920` (`PerpDex` sequence reader), twice | `0x524c780`, tree drop, 194 bytes in the node, 203 in the build |

The owner table (`RE-001-node115-function-owners`) gives `sysroot:core` for both (drop slot of a vtable, and a copy).

## How it was found

Observations:

- `0x5b28a00` drops `[Half<_>; 2]` at `+0xa8` (callee `0x5b0f1b0`), a hash table at `+0x18`, the order slab (`0x5b0b8c0`),
  and at `+0xe8` an `L1Map` whose deque rows are 0x70 bytes (`imul rsi, r12, 0x70` twice) and whose row drop is
  `0x585f000`. That row drop calls `0x57d7130` once per row.
- The `Book` of `RE-001-node115-fam-a-type-drop-glue` (library of `RE-008-fam-a-order-decoders`) compiles to the same
  instructions except the row size of that map: 0x88 bytes (`shl rax, 7; lea rsi, [rax + r12*8]`).
- `0x57d7130` frees a tree at row `+0x58` (out-of-line call), a buffer of 8-byte items at `+0x18` (capacity at `+0x18`,
  pointer at `+0x20`), and an `L1Map` of 0xe0-byte rows at `+0x38`; the words `+0x28` and `+0x30` are not read. That is
  the drop of `(User, BookUserState)` with a 0x58-byte value: a set, a `VecDeque` of 8-byte items (capacity, pointer,
  head, length) and one `L1Map`.

Change in this packet (the only one; `harness/l/src/book.rs`):

```rust
pub struct BookUserState<M: Market> { b: BTreeSet<BookOrderKey>, r: std::collections::VecDeque<Oid>, u: L1Map<Oid, UntriggeredOrder<M>> }
```

With it the compiled `drop_in_place::<Book<PerpMarket>>` has the node row size and equals both FDEs outside relocations.

Inferences: the node `BookUserState` holds three owned fields of these sizes. The field names, the element type of the
deque (any 8-byte `Copy` item fits) and the value type of the map are not shown by these bytes; the `From` conversion
in the harness exists only to keep the library compiling.

## Unknowns

- `0x57d7130` (registered earlier with a stand-in) is still not reproduced by this library: the build inlines the set
  drop (295 bytes against 174). That is why the tree drop callee of both windows differs (203 against 194 bytes).
  It probably depends on the codegen unit of the set drop; not tried.
- The node type names are not known; the window labels name the harness types.
- The 6,304-byte clone `0x5201f30` and the 4,179-byte drop `0x51c1f00` on the same part list are not done here.

## Reproduce

Linux x86-64, rustc and Cargo 1.95.0, Python 3 with capstone. From the repository root:

```sh
p=research/work-items/RE-001-node115-p08-book-drop
sh $p/build.sh SCRATCH
PYTHONPATH=tools python3 $p/match.py SCRATCH/objects
python3 tests/test_p08_book_drop_115.py
```

The link step of `build.sh` fails by design (the allocator is only declared). `match.py --register` writes
`windows.json`, `bodies.bin` and the shard. `build.sh`, `gen.py`, `relnode.py`, `relobj.py`, `typelib.py`, `skip.txt`
and the harness are copies of `RE-001-node115-fam-a-type-drop-glue`; `match.py` differs only in shard name, id prefix
and the `Book` label. `starts.txt` is the function list of part rust-core-p08. `offline.log` holds a clean rebuild with
every number above (the count of compiled drop functions varies slightly between builds: 8,604 and 8,607; the windows do not). Its near-diff line comes from a scratch helper that is not committed; the table numbers come from
`match.py`.
