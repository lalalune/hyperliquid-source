# RE-015 #3921: Three more profiled read closures of info queries, and two open ones

- Component: info-api. Issue: #3921.
- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Static comparison only. Nothing from the node and no harness is run. No gate is requested.

**Result.** Three complete functions of the node equal functions that rustc 1.95.0 emits for the independently written harness of this packet. Two more were
tried and are **not** matched.

| Node function | End | Bytes | Raw equal | Result |
|---|---|---:|---:|---|
| 0x2a43d70 | 0x2a44603 | 2,195 | 2,006 | equal outside 48 bound fields, unwind program and exception table equal |
| 0x2a44f40 | 0x2a4594e | 2,574 | 2,364 | the same, 53 fields |
| 0x2a4d0e0 | 0x2a4dc17 | 2,871 | 2,651 | the same, 55 fields |
| 0x2a57250 | 0x2a58032 | 3,554 | - | open: same length, unwind program and exception table, 15 fixed bytes differ |
| 0x2a48e80 | 0x2a4960a | 1,930 | - | open: 1,913 bytes built |

"Raw equal" counts the bytes that agree without any masking; every byte that differs lies in a relocation field. `records.json` lists every field.

## Observations

Each function is the closure that the profiled lock runs inside an outer lock scope. The lock part is the one described in RE-012-node115-state-value-reads
and RE-015-i3921-profiled-query-reads-115. The chain is the box at lock+0xb00.

| Function | What it reads | Reply |
|---|---|---|
| 0x2a43d70 | 0x2b6e2b0 (registered as indexmap 2.7.1 `get`) with chain+0x13f8 and a captured 20-byte key; then a second 20-byte key in the map at +0x80 of the row | 8-byte number, 0 when either is absent |
| 0x2a44f40 | 0x2b7ca30 (reply, chain, copy of a 0x30-byte captured request, pointer to the 20 bytes at +0x18 of the captured original) | 0x70 bytes; tag 0x1a2 is a string, any other tag is released by 0x29ec3c0 |
| 0x2a4d0e0 | a captured 20-byte key in the map at chain+0x4b88 | optional copy: a tree cloned by 0x245e760 and an 8-byte number |
| 0x2a57250 | an optional vector at chain+0x4450 of 0x50-byte rows; 5 bytes at +0x45 of every row; 0x2f055b0 (row, chain+0x90, copy of the 12 bytes at chain+0x60) | optional pair of vectors, 5-byte and 0x38-byte items |
| 0x2a48e80 | the vector at chain+0x1330 of 0x510-byte rows, folded by 0x294b8d0 with the vector at chain+0x4630 of 0x200-byte rows | vector of 0x110-byte items |

- The two maps read inline have two forms: a ring searched by `VecDeque::binary_search_by` (0x24c65e0 for 0x20-byte rows, 0x4554610 for 0x38-byte rows) and a B-tree.
- 0x245e760 allocates tree nodes of 0x148 bytes with the length at +0xe6 and the edges at +0xe8. Eleven 20-byte keys fill the space, so the tree has no values: it is a set.
  A map with 16-byte values gives the same closure bytes but clone and release helpers of other sizes.
- In 0x2a44f40 three unwind paths call three different 33-byte releases: 0x29e2ec0, 0x29e6d80 and 0x29ea1b0. They belong to the reply, the reply with its overlap and
  the timed reply. The harness builds the same three functions, each equal to the node's.

## Source shape that decides the bytes

- 0x2a44f40 and 0x2a4d0e0: one `#[inline]` helper (`Lock::whole`) measures, records and reports.
- 0x2a43d70: only the part under the guard (`Lock::under`) is `#[inline]`; the rest is inlined always.
- The slot of the call-site copy is declared before the closure's slot. With the copy made first, 208 fixed bytes of 0x2a44f40 and 45 of 0x2a4d0e0 differ.
- 0x2a44f40: the chain is dereferenced first, then the request is moved into a slot of its own, then the user is taken from it. The compiler forwards that last copy to the
  captured original. Four other orders of these three steps gave the same length with 121 to 145 fixed bytes different.
- 0x2a44f40: the closure calls a small accessor in another module, which forwards to the placeholder. Two development builds that called the placeholder directly from the
  closure gave 2,625 bytes. Why this matters was not examined further.

| Function | `read_whole` | `read_under` |
|---|---:|---:|
| 0x2a43d70 | 2,183 | **2,195 equal** |
| 0x2a44f40 | **2,574 equal** | not recorded |
| 0x2a4d0e0 | **2,871 equal** | not recorded |

The other sizes in this section come from development builds of the same harness with more variants; the packet does not rebuild them.

## Open closures

`near.py` rebuilds the harness and prints size, instruction count and differing instruction runs. Its output is in `offline.log`.

- 0x2a57250: two pairs of independent instructions are exchanged. At +0x31a the node clears edx before r11d; at +0x592 it reloads r11 one instruction later. About twenty spellings
  of the reply (order of the fields, `match`, `if let`, `map`, helper functions, methods) gave 15 differing bytes, 59 differing bytes or another length.
- 0x2a48e80: all calls correspond in order and the fold is the same size as 0x294b8d0. The register allocation differs: the node spills the reply pointer at the entry and recomputes the
  address of the raw lock in both arms before the release; the harness keeps the reply pointer in r13 and spills the lock address. Collecting in another module, `with_capacity` and `extend`,
  and other closures around the guard did not change this.

## Inferences

All names (vault, followers, allowance, summaries, pairs) and the reading of the 12 bytes at chain+0x60 as a time. The owning variants of `ActionError` other than the string of the reply are
placeholders that make its release a function of its own, as 0x29ec3c0 is in the node. One compiled body can fit several types.

## Unknowns and placeholders

- The harness bodies of `vault` (0x2b6e2b0), `answer_by` (0x2b7ca30), `sampler::sample_one_in` (0x1562120) and `sampler::record` (0x4771f70) are placeholders. They are tied to the node
  only by their place in the caller. This packet does not match them. 0x2b7ca30 has no entry of its own in `research/byte-windows/`; the other three have one.
- `records.json` states for every callee whether the harness built an equal body.
- The outer lock scopes, the vtables of the lazy report and the callers are not claimed.
- Only 16 codegen units were built.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0:

```sh
python3 -B research/work-items/RE-015-i3921-profiled-reads-r2c-115/verify.py --rebuild --controls
python3 -B research/work-items/RE-015-i3921-profiled-reads-r2c-115/near.py
```

`verify.py` alone replays the stored bodies. The build is offline and uses the vendored crates in `src/`; `HLM_TARGET` moves the build folder. The controls corrupt
a stored body, a field, a binding, a constant, the unwind program or the exception table, and each must be rejected. `registry-shard.json` holds the proposed windows;
the registry itself is not changed by this packet.
