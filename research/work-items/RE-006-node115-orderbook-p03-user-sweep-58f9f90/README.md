# RE-006 node 115 · book user sweep 0x58f9f90 and its three copies (partial)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`. Result:
**partial**. One compiled body has the full FDE extent (775 bytes) of all four functions and differs from each in
51 bytes outside relocation fields. None is byte-identical.

## Observations

* 0x58f9f90, 0x58fa2a0, 0x58fa5b0 and 0x58fa8c0 are four 775-byte FDEs with the same code apart from call
  displacements. Each clones the user map at book +0xe8 (an enum: deque of 0x70-byte rows, or a BTreeMap;
  `BTreeMap::clone` subtree 0x52230b0 / 0x522cfa0, `VecDeque::clone` 0x5844a20 / 0x58417b0), walks the clone
  (tree path through `btree_map::Iter::next` 0x5135280) and calls a per-user cancel for every user with
  `EDX = 1` and reason `R9D = 12`: 0x58f40f0, 0x58f43e0, 0x58f46b0 and 0x58f49a0 in address order. It then drops
  the clone (`BTreeMap` drop 0x52472e0 / 0x524c780, `VecDeque` drop 0x585f7a0 / 0x585f000; unwind drop of the
  map 0x5949fa0 / 0x5949f30).
* The callee lists pair 0x58f9f90 with 0x58fa5b0 and 0x58fa2a0 with 0x58fa8c0 on the clone and drop helpers, so
  there are two user-state types. Which book kind each copy serves is not established here.

## Source and method

[lib.rs](lib.rs) is the model: `s::sweep` passes `book.users.clone()` by value to an inline `each` that
loops over `users.keys()` and calls `cancel(book, *user, true, ex, journal, 12)`. The user value type is a
stand-in with the same size (0x58 bytes) whose fields keep the clone and drop helpers out of line; it is not a
claim about the node's user state. `cancel` is an unwinding placeholder. [record.py](record.py) builds lib.rs as an
rlib at 3 codegen units and links [main.rs](main.rs) with ThinLTO (rustc 1.95.0), then compares the one compiled
`sweep` body with all four FDEs. The same body is compared with copies whose callees differ.

## Comparison

| Target | Bytes | Raw-equal | Non-relocation bytes | Equal non-relocation | Relocation-qualified |
|---|---:|---:|---:|---:|---|
| 0x58f9f90 | 775 | 676 | 719 | 668 | no |
| 0x58fa2a0 | 775 | 676 | 719 | 668 | no |
| 0x58fa5b0 | 775 | 676 | 719 | 668 | no |
| 0x58fa8c0 | 775 | 676 | 719 | 668 | no |

The control flow, the callee list and the frame size (0x98) are the same. The 51 differing bytes are stack-slot and
register choices: node #115 has `VecDeque::clone` write its result straight into the slot that then holds the
cloned map (rsp+8); the build uses a temporary at rsp+0x50 and moves it to rsp+0x10, which shifts the later slot
offsets, and rsi and rdi are exchanged in the deque span arithmetic that follows. Controls in [compiled.json](compiled.json): the lib at 2 or 4 codegen units gives
2,415 or 1,222 bytes. Raw output: [offline.log](offline.log).

## Unknowns

* The real user-state type, the names of the functions and the meaning of `EDX = 1` and reason 12.
* What allocates the clone temporary to the map slot in node #115. Variant order of the map and iterator enums,
  inline attributes on `each`, a let binding before the call and a closure-based loop were tried in scratch
  builds; none of them closes the gap.

## Replay

On Linux x86-64 with rustc 1.95.0:

```sh
python3 research/work-items/RE-006-node115-orderbook-p03-user-sweep-58f9f90/record.py --out <scratch dir>
```

Add `--write` to rewrite bodies.bin and compiled.json. Keep `--out` outside the repository.
