# RE-010 #3924: How do the #115 order consumers link the children of a resting normalTpsl parent?

- Component ID: `action-dispatch` (issue #3924, task RE-010). This covers the
  book call that the three order consumers make after the children of a
  `normalTpsl` group are placed, when the parent rests.
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `c42fcaccaf2c977e212abd366864abc1339062e6`. No reference source was used.
- Claim status: `verify.py` re-derives the observations from the ELF: FDE
  bounds, the equality of each perp/spot pair, the oid hash, the call sites
  and their argument set-up, and 104 emulated vectors with 18 corruption
  controls. Type names (IndexMap, hashbrown, VecDeque, BTreeMap, slab) are
  inferences from the code shape. Unknowns are listed under Results.
- Scope included: the four link functions `0x23dfa20`, `0x23df180`,
  `0x58edb20` and `0x58ee320`, run with their lookups as target code, and a
  Rust model of their effect with a test against every vector.
- Scope excluded: the meaning of the record fields other than the parent and
  children links, the modify-order caller `0x58f87f0` of `0x58edb20`
  (exchange lane), panic paths and exception cleanup, and identity matching
  of these bodies.

[RE-010-node115-order-waiting-statuses](../RE-010-node115-order-waiting-statuses/README.md)
recorded the call as `link(777)`: with payload byte `+0x51` nonzero, the
ordinary consumer passes the parent's order ID (payload `+0x38`) and the
children's IDs to `0x23dfa20` (perp) or `0x23df180` (spot). This packet
resolves what that call does.

[RE-010-i3919-exchange-ownership-link-merge](../RE-010-i3919-exchange-ownership-link-merge/README.md)
read `0x58edb20` statically: the incoming IDs absent from the destination's
list are appended once, in incoming order; every incoming ID then gets the
parent written into its record, also when the destination is not found; the
incoming allocation is released. It left the lookups (`0x4ef4010` and the
other representations) opaque and claimed no Rust implementation. The runs
below agree with each of those statements. They add the ordinary pair and the
timed spot copy, the lookup rules, the layout of every level the lookups
read, and a model.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7,
`tools/x86_115.py` SHA-256
`9bcfa7339e2ba137e47f7be9172dc14fd22a135e5352e9647961a9e97b346a0f` and
rustc 1.95.0 (59807616e 2026-04-14). The verifier runs in about 2 s.

```sh
p=research/work-items/RE-010-node115-tpsl-parent-link
python3 -B "$p/verify.py" > work/tpsl-parent-link.log && cmp work/tpsl-parent-link.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test tpsl_link
```

`verify.py --write` regenerates `vectors.tsv`. The default mode requires the
file to equal the derived table, requires the four functions to agree in
every case, then requires all 18 controls to fail.

## Evidence

All addresses are linked ELF virtual addresses. FDE ranges are half-open.

### Functions and call sites

| Function | FDE | Size | Called from (only call in that consumer) | Lookups it calls |
| --- | --- | --- | --- | --- |
| perp | `0x23dfa20..0x23e02b6` | 2,198 B | `0x2c28f20` at `0x2c2a74c` | `0x26f5c10`, `0x24c6ea0`, `0x24c68e0` |
| spot | `0x23df180..0x23dfa16` | 2,198 B | `0x2c28f20` at `0x2c2ad32` | same |
| timed perp | `0x58edb20..0x58ee311` | 2,033 B | `0x5561980` at `0x5563242`, `0x55650b0` at `0x5566972` | `0x4ef4010`, `0x57f7bd0`, `0x57fbf50` |
| timed spot | `0x58ee320..0x58eeb11` | 2,033 B | `0x5561980` at `0x55637c2`, `0x55650b0` at `0x5566ef2` | same |

Each spot body equals its perp body instruction for instruction, except for
internal branch targets (88 instructions shifted by `0x8a0`, 77 by `-0x800`).
Both pairs also call `0x63f0a50` from their cleanup pads. The lookups:
`0x26f5c10..0x26f5d04` and `0x4ef4010..0x4ef414f` probe the oid index (the
timed one also holds the hash and the single-entry test),
`0x24c6ea0..0x24c7067` and `0x57f7bd0..0x57f7d97` search users,
`0x24c68e0..0x24c6a14` and `0x57fbf50..0x57fc084` search oids.

All three consumers keep the parent's placement payload at `[rsp + 0x370]`.
Its byte `+0x51` (`movzx eax, byte ptr [rsp + 0x3c1]`) is staged at
`[rsp + 0x360]` (perp, `0x2c2a66b`) or `[rsp + 0x2f0]` (spot, `0x2c2ac40`) in
`0x2c28f20`, and at `[rsp + 0x1a0]` (`0x556314e`) or `[rsp + 0x38]`
(`0x55636c9`) in `0x5561980` (`0x3730` later in `0x55650b0`). Each call
follows `cmp byte ptr [<slot>], 0` and `je` past it (`0x2c2a712`, `0x2c2acf8`,
`0x5563203`, `0x5563786`). The arguments are `rdx` = `[rsp + 0x3a8]` (payload
`+0x38`, the parent oid), `rcx` = a copy of the child-oid `Vec<u64>`
(`[rsp + 0x50]` to `[rsp + 0x70]` in `0x2c28f20`, `[rsp + 0x60]` to
`[rsp + 0x80]` in the timed consumers), `rdi` = the book and `rsi` = the
20-byte user (`[rsp + 0x10]`, or `[rsp]` in the timed consumers). The
emulation of `0x2c28f20` in the order-waiting-statuses packet recorded the
call only with byte `+0x51` nonzero.

The oid hash is `rotate_left(oid * 0xf1357aea2e62a9c5, 20)`: inlined at
`0x23dfa95` and `0x23dfe23` in the ordinary perp body, inside `0x4ef4010` at
`0x4ef4042` for the timed pair.

### Book layout read by the functions

Over all runs the functions read these book qwords and no other:
`+0x8`, `+0x10`, `+0x18`, `+0x20`, `+0x88`, `+0x90`, `+0xe8`, `+0xf0`,
`+0xf8`, `+0x100`.

| Level | Layout (inferred type) |
| --- | --- |
| oid index, book `+0x0` | entries `{hash, key, value}` of 24 B at `+0x8`, count `+0x10`; hashbrown control bytes `+0x18`, bucket mask `+0x20`; groups of 16, `h2 = hash >> 57` (an `IndexMap<u64, usize>`) |
| slab, book `+0x80` | `Vec` of 0x110-byte entries, pointer `+0x88`, length `+0x90`; entry dword `+0` is 2 when vacant, the order record at `+0x20`, the user's 20 bytes at `+0xf8` |
| orders off the book, book `+0xe8` | qword `+0xe8` = `0x8000000000000000` selects a `BTreeMap<user, V>` (root `+0xf0`, height `+0xf8`; node: V at `+8`, stride 0x58; keys at `+0x3d0`, stride 20; length u16 `+0x4ae`; edges `+0x4b0`), otherwise a `VecDeque<(user, V)>` sorted by user (capacity, pointer, head, length; 0x70-byte elements, V at `+0x18`) searched with `memcmp` over 20 bytes |
| a user's orders, V `+0x20` | the same choice over oids: `BTreeMap<u64, W>` (node: keys at `+8`, W at `+0x60`, stride 0xd8; length u16 `+0x9aa`; edges `+0x9b0`) or a sorted `VecDeque<(u64, W)>` (0xe0-byte elements, W at `+8`) |
| W | first dword 2: the order record starts at `+8`; otherwise at `+0` |
| order record | parent `Option<u64>`: tag qword `+0x10`, oid `+0x18`; children `Vec<u64>`: capacity `+0x30`, pointer `+0x38`, length `+0x40` |

The two deque searches follow the two-slice form of std's
`VecDeque::binary_search_by` (compare with the first element of the wrapped
part, then search one slice); the caller maps the logical index to the
buffer with `index + head`, minus the capacity when that reaches it.

### Emulated vectors

`tools/x86_115.py` runs each function from its entry to its return with
`m.run`, callee-saved registers checked, on a book built in the emulated
heap from the state column of `vectors.tsv`. The lookups and the
one-entry index test run as target code. Hooks serve only `memcmp` (import
slot `0x64dfb50`), the growth slot `0x64e5048` (`0x43bbcd0`, modeled as
capacity `max(4, 2 * capacity)`) and the release slot `0x64df4a0`
(`0x635de30`). A construction check runs `0x26f5c10` on a five-entry index
built with the hash above: it finds each entry at its position and reports an
absent oid as absent.

After a run, `verify.py` reads each record's parent and children back and
compares the constructed heap byte for byte with its state before the run.
Every changed byte must lie in a record's parent or children field (or in a
children buffer the run grew); `writes` names those fields. The release must
be exactly one call with the argument vector's pointer, capacity × 8 and
`edx` 0, and none for capacity 0.

Vacant slab entries keep the bytes of a removed order of the run's user (the
user at `+0xf8`, a record at `+0x20`), so only the tag stops a match.

The 26 cases give the same `after`, `writes` and `calls` for all four
functions:

| Case | Result |
| --- | --- |
| resting parent, children off the book (one-entry and three-entry index, BTreeMap or deque at either level, wrapped deques, tag-2 values) | parent lists the children in argument order; each child's parent is 777 |
| parent off the book | the same, through the user's map |
| indexed parent of another user, in a vacant slot, or in a slot past the slab's end, also listed off the book | parent not changed (its off-book copy is not searched); children still get parent 777 |
| parent missing, or the user has no off-book map | children that resolve still get parent 777 |
| child already listed, or listed twice in the argument | appended once |
| child that does not resolve | still appended to the parent's list; no record written for it |
| child resting in the book (indexed) | its slab record gets parent 777 |
| indexed child of another user, also off the book under the run's user | not linked: the index entry wins |
| child with an earlier parent | parent replaced by 777 |
| parent holding five children, three new | list of eight, one growth |
| no children (capacity 0, or capacity 2) | nothing written; release only for capacity 2 |
| parent is its own child | the parent lists itself and gets parent 777 |

Observations from these runs (all four functions):

- An `(user, oid)` pair resolves through the oid index first. If the index
  holds the oid, only its slab entry is used, and a vacant entry, an index
  past the slab's end or another user resolves to nothing. Only an oid that
  the index does not hold is looked up in the user's off-book orders.
- If the parent resolves, each argument ID that its children list does not
  yet hold is appended, in argument order, whether or not that child
  resolves.
- Then every argument ID that resolves gets the parent: qword `+0x10` = 1 and
  `+0x18` = the parent oid. This pass runs whether or not the parent
  resolved, and repeats for a repeated ID.
- The argument vector is released when its capacity is nonzero.
- Nothing else in the constructed heap changes.

### Controls

Each control patches target bytes and reruns one case; all 18 must change
`after`, `writes` or `calls`, or stop the run. They cover the parent tag
store (`0x23e010a`, `0x23df86a`, `0x58ede80`, `0x58ee680` imm 1 -> 0), the
stored parent oid (`[rsp+0x38]` -> `[rsp+0x28]` at `0x23e010e`, `0x23df86e`),
the duplicate test (`jne` -> `je` at `0x23e01ed`, `0x23df94d`, `0x58eea4d`),
the vacant test (`cmp ..., 2` -> 3 at `0x23dfaf3`, `0x58edbb2`), a vacant slot
falling back to the off-book map (`je 0x23dfd5a` -> `je 0x23dfb3c` at
`0x23dfaf7`), the user compare (`cmp eax, 0xffff` -> `0xfffe` at `0x23df288`),
the tag-2 offset (`cmp dword ptr [rax], 2` -> 3 at `0x23e0159`, `0x23df85c`),
the off-book representation test (`jne` -> `je` at `0x23df645`), the index
key compare (`+8` -> `+0x10` at `0x26f5c8f`) and a 16-byte user `memcmp` in
`0x24c6ea0` (all five `mov edx, 0x14`).

## Implementation and comparison

`src/action-dispatch/src/tpsl_link.rs` (MIT, independently written):
`LinkBook { index, slab, off_book }`, `OrderLinks { oid, parent, children }`,
`LinkBook::order_mut` (the resolution rule) and
`LinkBook::link_tpsl_children(user, parent, children)`. The model keeps no
layout and no capacity: the map representations, rotations and tag-2 values
of the vectors only choose the layout of the emulated book.

`src/action-dispatch/tests/tpsl_link.rs` parses `vectors.tsv`, builds each
state, runs the model and requires the rendered state to equal `after` (with
the layout mark `*` removed) and the set of changed fields to equal `writes`,
for all 104 rows; a second test checks that an indexed parent in a vacant
slot is not looked up off the book.

Mutation runs of the model, each reverted (`work/`, not committed): ignoring
the slab user, skipping the children pass when the parent is missing,
dropping the duplicate test, and searching off-book orders before the index
each make `link_model_matches_the_four_link_functions` fail.

No byte-identity comparison of these bodies is attempted here.

## Results and limitations

- 4 link functions, 104 vectors (26 cases each), all four equal in every
  case; 18 of 18 controls rejected; the Rust model matches 104 of 104 rows.
- Unknown: what the slab entry's other fields, V's first 0x20 bytes and W's
  tags 0, 1 and 2 mean; which book states the node actually reaches (the
  vectors include states such as a vacant indexed slot or a parent listed as
  its own child to pin the rule, not because the node produces them).
- Unknown: the modify-order calls of `0x58edb20` at `0x58f8969` and
  `0x58f8c6e`, and whether a `0x23dfa20` caller exists outside `0x2c28f20`
  (the census here covers the three consumers).
- Not run: panic exits (`0x1680cbf` bounds check, `0x1681da0` probe
  overflow) and the cleanup pads.
- No progress gate is requested.

Next question: wire `LinkBook::link_tpsl_children` into the `normalTpsl`
model of `reply.rs` (`normal_tpsl_group`) so that a resting parent links its
placed children, and check the combined items and links against
`RE-010-node115-order-waiting-statuses`.
