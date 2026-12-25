# RE-006 node 115 · order relation step 0x23e4340 and its twin 0x23e47e0 (partial, unmatched same-extent candidates)

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Component `orderbook`. Result:
**partial**. One compiled body has the full FDE extent (1,171 bytes) of both functions and differs from each in
29 bytes outside relocation fields. Neither is byte-identical. Both windows are registered as comparisons
(label "unmatched same-extent candidate"), not as matches.

## Observations (from the bytes, see offline.log and records.json)

* 0x23e4340 and 0x23e47e0 are two 1,171-byte FDEs with the same code apart from two call targets: the first
  calls 0x23d4140 (1,604 B) and 0x23cdb30 (1,081 B), the twin calls 0x23d3af0 (1,604 B) and 0x23cdf70
  (1,126 B). Callers: 0x23ebea0 and 0x23f0a80.
* Body: look the order up by oid (FxHash `IndexMapCore::get_index_of` 0x26f5c10, slab entry, user compare
  with `memcmp`), else through the per-user state (`VecDeque::binary_search_by` 0x24c6ea0 / 0x24c68e0 or an
  inlined B-tree search); read the relation at order +0x20 (dword tag, Child = 1, u64 at +0x28); test the id
  against a `BTreeSet<u64>` whose root and height arrive in RCX and R8 (search inlined); on a hit force the
  `LazyLock` static at 0x64f01c0 (RIP-direct) and return; otherwise call the first callee with a copy of the
  user, then the second with the user, the id, two u64 arguments and the byte 11.
* The 29 differing bytes are the same in both copies (offline.log, `--listing`): six spill slots are assigned in
  a different order (node #115 puts the set root at rsp+0x30 and its height at rsp+0x38; the build puts the
  root last at rsp+0x58, so the other five shift by 8), and the reload of the root comes before the
  `cmp dword [rax], 2 / sete / lea` sequence in node #115 and after it in the build. Control flow, frame size,
  callees, constants and data references are equal.

## Ownership

The owner table (RE-001 owners.tsv) lists both functions as `lead crate:indexmap` by the `library-location` rule,
which sees only the inlined IndexMap and std locations. The callers, the Book field offsets (oid map, slab of
0xe0-byte entries, per-user L1Map), the order relation enum and the reason byte are book code, so the windows are
registered under `orderbook`. This is an inference from callers and layout, not from a symbol.

## Source and method

[harness/src/main.rs](harness/src/main.rs) has `rel::on_rel` and the `order_ref` lookup;
[harness/src/lib.rs](harness/src/lib.rs) has stand-in Book, Order, Node, Tracked and L1Map types with the
offsets the bytes show. The two callees are `#[inline(never)]` placeholders, and `driver` is a build device: a
private function with a single local caller lets LLVM argument promotion pass the set as root and height, as in
node #115. `ARGUMENTS` is a `LazyLock<String>` in the bin crate. The harness is built with cargo (rustc 1.95.0,
ThinLTO, 32 codegen units, jemalloc, vendored indexmap 2.7.1 / hashbrown 0.15.2 / rustc-hash 2.1.0 from
`src/`, lockfile without registry packages). [verify.py](verify.py) rebuilds it, compares the one compiled body
with both FDEs, resolves every relocation in the target and records the exact differing offsets; verification
fails if those offsets change.

## Unknowns

* The real names and types: the stand-in types reproduce the offsets only.
* What makes node #115 spill the set root first. In scratch builds (not logged here) codegen units 16 to 256,
  `&mut Book`, an `Option<&Order>` return, `then_some` versus `if`, other relation enum shapes,
  `skip.get(..).is_some()`, a `BTreeMap<u64, ()>` set and `LazyLock::force` all left the same slot order.

## Replay

On Linux x86-64 with rustc 1.95.0 from the repository root:

```sh
python3 research/work-items/RE-006-node115-order-rel-candidates/verify.py --rebuild --self-test --listing
```

`--generate` rewrites bodies.bin and records.json from a fresh build. `--listing` needs capstone.
