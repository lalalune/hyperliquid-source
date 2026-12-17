# RE-010 #3924: Which #115 order-consumer paths write order item tags 2 (waitingForFill) and 3 (waitingForTrigger)?

- Component ID: `action-dispatch` (issue #3924, task RE-010). This covers the
  items of success tag 0 that the three order consumers build for TP/SL
  groups: grouping 1 (`normalTpsl`) and grouping 2 (`positionTpsl`).
- Target release and full SHA-256: Linux x86-64 node #115,
  `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: investigation base
  `b7aa881a8f3bead553b3651a3807f4322524b3da`. No reference source was used.
- Claim status: `verify.py` re-derives the observations from the ELF: FDE
  bounds, both group tables of each consumer, every tag-3 store and
  `xor al, 3`, the five stores of the empty-group word 0x6e, the parent
  placement exits and the instructions around them. It interprets the four
  TP/SL arms of `0x2c28f20` with `tools/x86_115.py`. Inferences are marked.
  Unknowns are listed under Results.
- Scope included: the static census of the three consumers, 40 emulated
  item vectors of the ordinary consumer (a failing parent and groups
  without an order included), 12 corruption controls, and the Rust
  functions that build the TP/SL items.
- Scope excluded: the placement engine (`0x2c6a640`, `0x2c6b3b0`) and how
  it sets payload byte +0x51, the book functions called after the loops,
  the success path from the arm entry to the parent's item, and emulation
  of the timed consumers `0x5561980` and `0x55650b0`.

[RE-010-node115-order-status-writers](../RE-010-node115-order-status-writers/README.md)
mapped tags 0 and 1 and ended with this question.

## Correction after the round-3 review

The first version planned placement results only for the rows the target
placed, and `tests/tpsl_items.rs` fed the models only those (`take(placed)`).
A reviewer mutated `position_tpsl_items` to keep consuming placements after
an error and the test still passed: that the target places no row after a
failed `positionTpsl` placement was shown only inside the emulator. Every
case now plans one result per row (`second order fails`: ok, err 77, ok for
3 rows; `first order fails`: err 77, ok for 2 rows), and the target still
places 2 and 1 of them. The test feeds every planned result through a
counting iterator and requires the models to consume exactly `placed`. A
14th case, a failed first child with the parent resting, gives `parent`,
`err:77`, `ok:2` for both kinds. Under the reviewer's mutation the test now
fails.

## Reproduce

From the repository root on Linux x86-64, with Python 3.12.3, Capstone 5.0.7
and rustc 1.95.0 (59807616e 2026-04-14). The verifier runs in under 1 s.

```sh
p=research/work-items/RE-010-node115-order-waiting-statuses
python3 -B "$p/verify.py" > work/order-waiting-statuses.log && cmp work/order-waiting-statuses.log "$p/verify.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
CARGO_TARGET_DIR=work/target/action-dispatch cargo +1.95.0 test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test tpsl_items
```

`verify.py --write` regenerates `vectors.tsv`. The default mode requires
the file to equal the derived table, then requires all 7 controls to fail.

## Evidence

All addresses are linked ELF virtual addresses. FDE ranges are half-open.

### Group dispatch

Each consumer jumps through a 4-entry table on the grouping
(`src/action-dispatch/src/order_batch.rs`: 0 `na`, 1 `normalTpsl`,
2 `positionTpsl`, 3 priority). Entries 0 and 3 are the same arm in all six
tables.

| Consumer | FDE end | Perp table: arms 0/3, 1, 2 | Spot table: arms 0/3, 1, 2 |
| --- | --- | --- | --- |
| `0x2c28f20` | `0x2c2c46b` | `0x60a768`: `0x2c29666`, `0x2c29894`, `0x2c29953` | `0x60a758`: `0x2c2956b`, `0x2c29cfe`, `0x2c29ddf` |
| `0x5561980` | `0x55650a3` | `0x926b78`: `0x55620e6`, `0x556231d`, `0x5562411` | `0x926b68`: `0x5561fe4`, `0x55627d8`, `0x55628bf` |
| `0x55650b0` | `0x55687d3` | `0x926b98`: `0x5565816`, `0x5565a4d`, `0x5565b41` | `0x926b88`: `0x5565714`, `0x5565f08`, `0x5565fef` |

### The tag stores

A linear sweep of each consumer finds exactly two
`mov byte ptr [rax + rcx + 8], 3` and exactly two `xor al, 3`:

| Consumer | Direct tag 3 (perp, spot) | `xor al, 3`: source byte -> slot (perp, spot) |
| --- | --- | --- |
| `0x2c28f20` | `0x2c29a4d`, `0x2c29ee6` | `0x2c2b42f`: `[rsp+0x360]` -> `[rsp+0x2f0]`; `0x2c2b7fb`: `[rsp+0x2f0]` -> `[rsp+0x168]` |
| `0x5561980` | `0x5562510`, `0x55629df` | `0x5563a22`: `[rsp+0x1a0]` -> `[rsp+0x290]`; `0x5563ecf`: `[rsp+0x38]` -> `[rsp+0x1a0]` |
| `0x55650b0` | `0x5565c40`, `0x556610f` | `0x5567152`: `[rsp+0x1a0]` -> `[rsp+0x290]`; `0x55675ff`: `[rsp+0x38]` -> `[rsp+0x1a0]` |

Each direct store follows `mov word ptr [rax + rcx], 0x1a2` (`Ok`) in a
0x70-stride item vector. In `0x2c28f20`:

- `positionTpsl` (arms `0x2c29953`, `0x2c29ddf`): each 0x48-byte row goes to
  placement (`call 0x2c6a640` at `0x2c29c74`, `call 0x2c6b3b0` at
  `0x2c2a106`). If the result word is 0x1a2, the item is word 0x1a2 and tag
  3. Any other word branches away (`jne 0x2c2ad55` at `0x2c29c83`).
- `normalTpsl` (arms `0x2c29894`, `0x2c29cfe`): the first row is the parent.
  After its placement, the filled/resting writer (`call 0x2d3abc0` at
  `0x2c2a5da`, `call 0x2d3aeb0` at `0x2c2abaf`) builds the parent item.
  `movzx eax, byte ptr [rsp + 0x3c1]` (`0x2c2a66b`, `0x2c2ac40`) then reads
  byte +0x51 of the parent's placement payload. With more than one row
  (`cmp qword ptr [rsp + 0x230], 1` at `0x2c2a695`; `cmp r15, 1` at
  `0x2c2ac6a`), the child loop stages `byte ^ 3` and places each child
  (`0x2c2b6a2`, `0x2c2ba77`). On word 0x1a2 it stores the staged tag at
  `[rsp+0x288]` (`0x2c2b6fd`, `0x2c2bacd`) with word 0x1a2 at `[rsp+0x280]`.

### Emulated vectors

`tools/x86_115.py` runs each arm of `0x2c28f20` from a constructed frame to
the epilogue `0x2c29882`. The `positionTpsl` runs start at the arm. The
`normalTpsl` runs with a placed parent start at the `movzx` of payload byte
+0x51, with the parent item already in the item vector. The `normalTpsl`
runs with a failing parent or without a parent row start at the arm entry
(perp `0x2c29894`, spot `0x2c29cfe`). The harness serves:

- placement: the next planned result, word 0x1a2 with an order ID at +0x40,
  or an error word 0x77, with the rest of the 0x70-byte result filled with
  0x5a. Each case plans one result per row, and a placement beyond the plan
  stops the run;
- payload drops `0x2c85af0` and `0x2c89630`, vector growth (slots
  `0x64e7b18`, `0x64e5048`), `free` and `malloc`;
- recorders for `0x2753ed0`, `0x23d2790`, `0x23dfa20`, `0x23d2e50`,
  `0x23df180`, `0x2c31910`, `0x2c31ae0` and `0x2324d70`, and before the
  parent placement for `0x27881a0` and `0x22c1bb0`.

Each group holds its rows, then in the tag-2 cases one row whose first
qword is 2. The range handed to the target ends after the last row.
Correction: in the round-2 vectors the range ended before the tag-2 row,
so the target never read it. With the row inside the range, the items and
placements of those cases are unchanged, and the target does not place the
tag-2 row.

The one-item constructor behind slot `0x64e7b10` (`0x420cba0`) runs as
target code. The output vector is read through `[rsp+0x220]`.

`vectors.tsv` holds 20 cases for perp and for spot. The two kinds give the
same items and the same recorded calls in every case:

| Grouping | Case | Items after the parent | Recorded calls |
| --- | --- | --- | --- |
| `normalTpsl` | two children, rests byte 0 | 3, 3 | pair(101,102) |
| `normalTpsl` | two children, rests byte 1 | 2, 2 | pair(101,102), link(777) |
| `normalTpsl` | one child, byte 0 / byte 1 | 3 / 2 | - / link(777) |
| `normalTpsl` | second child fails, byte 1 | 2, err 77 | link(777) |
| `normalTpsl` | first child fails, byte 0 | err 77, 3 | - |
| `normalTpsl` | first child fails, byte 1 | err 77, 2 | link(777) |
| `normalTpsl` | row tag 2 ends the rows, byte 1 | 2 | link(777) |
| `normalTpsl` | byte 2 (outside the domain) | 1, 1 | pair(101,102), link(777) |
| `positionTpsl` | two orders | 3, 3 (no parent) | pair(101,102) |
| `positionTpsl` | three orders | 3, 3, 3 | - |
| `positionTpsl` | second of three fails | err 77 only, third row not placed | cancel(101), drop-items |
| `positionTpsl` | first of two fails | err 77 only, second row not placed | drop-items |
| `positionTpsl` | row tag 2 ends the rows | 3 | - |
| `normalTpsl` | parent fails, with two children or none | err 77 only, no child placed | drop-items |
| `normalTpsl` | no row, or a first row of tag 2 | err 6e only | - |
| `positionTpsl` | no row | err 6e only | drop-items |
| `positionTpsl` | a first row of tag 2 | no item | - |

In the last four lines the item vector holds no parent item.

Observations from these runs:

- A child's tag is `payload byte +0x51 XOR 3`: 3 for byte 0, 2 for byte 1.
  Byte 2 gives tag 1, so the tag is computed with `xor`, not chosen.
- A failed `normalTpsl` child is copied in place as its error item, and the
  later children are still placed, with the same tag rule (tag 2 after a
  failed first child of a resting parent). The parent item stays first.
- A failed `positionTpsl` placement ends the group. The orders already
  placed are passed to `0x2c31910` (perp) or `0x2c31ae0` (spot). No later
  row is placed: the planned results of the later rows stay unused. The
  output is one item, the failing error, built through `0x420cba0`. The
  items built so far go to `0x2324d70`.
- A failed `normalTpsl` parent ends the group the same way: its placement
  result becomes the only item and no child is placed.
- Exactly two placed orders (two children, or two `positionTpsl` orders)
  are passed together to `0x23d2790` (perp) or `0x23d2e50` (spot). With a
  nonzero byte +0x51, the parent order ID (payload +0x38, 777) and the
  children's IDs go to `0x23dfa20` (perp) or `0x23df180` (spot).
- A row whose first qword is 2 ends either loop.
- A `normalTpsl` group without a parent row, and a `positionTpsl` group
  with a row count of 0, give one item with error word 0x6e. A
  `positionTpsl` group whose first row has tag 2 gives no item.

### Groups without an order and a failing parent

`verify.py` checks these instructions of `0x2c28f20`:

- Exactly five `mov word ptr [rsp + 0x70], 0x6e`. `0x2c292bc` follows
  `cmp qword ptr [rcx + 0x10], 0; je` at the function entry (`0x2c28f3c`),
  an empty batch, and allocates the 0x70-byte item inline
  (`mov edi, 0x70` and the `malloc` slot `0x64df480`). The four others call
  the one-item constructor through slot `0x64e7b10` (`0x420cba0`):
  `normalTpsl` perp `0x2c2991b` (row count `[rsp+0x230]` 0 at `0x2c298f9`,
  or `cmp qword ptr [r13], 2` at `0x2c29910`), spot `0x2c29d7a` (`r15` 0 at
  `0x2c29d5e`, or the same tag test at `0x2c29d6f`), and `positionTpsl`
  perp `0x2c2a267` (`[rsp+0x230]` 0 at `0x2c299e5`) and spot `0x2c2a852`
  (`r15` 0 at `0x2c29e78`).
- The parent placement `call 0x2c6a640` at `0x2c2a540` (perp) and
  `call 0x2c6b3b0` at `0x2c2ab16` (spot) is followed by
  `cmp word ptr [rsp + 0x1b0], 0x1a2` and `jne 0x2c2b007` (`0x2c2a54f`) or
  `jne 0x2c2b36c` (`0x2c2ab2d`). Both targets copy the 0x70-byte result at
  `[rsp+0x1b0]` to `[rsp+0x70]`, pass it with the output vector in `r12` to
  the one-item constructor (`0x2c2b07c`, `0x2c2b3e1`) and call `0x2324d70`
  on the items built so far.

Inference: 0x6e is the error word that the batch selection model returns
for an empty batch (`Err(0x6e)` in `src/action-dispatch/src/order_batch.rs`),
and the arm checks repeat it for a group whose first order is missing. If
the group row count is the batch length tested at `0x2c28f3c`, the count-0
paths of the arms are unreachable and only the tag-2 path of `normalTpsl`
remains. That data flow, and whether a staged row can have tag 2, were not
traced.
Inference: byte +0x51 is the placement's "rests on the book" flag. The
placement packet reads bit 0 of the same byte (result +0x59) before the
resting-order charge in
[RE-010-node115-exchange-placement-results](../RE-010-node115-exchange-placement-results/README.md).
So the children of a resting parent wait for its fill (`waitingForFill`),
and other children wait for their trigger (`waitingForTrigger`). Every
`positionTpsl` order waits for its trigger. `0x23d2790`/`0x23d2e50` would
pair a TP with an SL and `0x23dfa20`/`0x23df180` would attach the children
to the parent. Their bodies were not interpreted.

The 12 controls fail:

- `xor al, 2` at `0x2c2b42f` and at `0x2c2b7fb`;
- the parent byte read from +0x50 at `0x2c2a66b` and at `0x2c2ac40`;
- direct tag 2 at `0x2c29a4d` and at `0x2c29ee6`;
- `jne` to `je` after the `positionTpsl` placement at `0x2c29c83`;
- `jne` to `je` after the parent placement at `0x2c2a54f` and at
  `0x2c2ab2d` (the runs reach the unhooked success path);
- word 0x6f at `0x2c2991b` (`normalTpsl`) and at `0x2c2a852`
  (`positionTpsl`);
- `cmp qword ptr [r13], 3` at `0x2c29d6f` (the tag-2 row is placed).

## Implementation and comparison

`src/action-dispatch/src/reply.rs` (MIT, independently written) adds:

- `OrderStatus::tpsl_child(parent_rests)`: `WaitingForFill` when the parent
  rests, else `WaitingForTrigger`;
- `normal_tpsl_items(parent, parent_rests, children)`: the parent's status,
  then one item per child, a failed child keeping its error;
- `position_tpsl_items(placements)`: `WaitingForTrigger` per placed order,
  or the first error alone. Later placements are not consumed;
- `EMPTY_TPSL_GROUP` (0x6e), `normal_tpsl_group(parent, children)`: the
  0x6e item when there is no parent row, the parent's error alone when its
  placement fails (no child consumed), else `normal_tpsl_items`;
- `position_tpsl_group(rows, placements)`: the 0x6e item without a row,
  else `position_tpsl_items`.

Their output is the item vector of `HandlerResult::Orders`.

`tests/tpsl_items.rs` (MIT) reads `vectors.tsv`. The models get every
planned result of a row through a counting iterator and must consume
exactly the `placed` count. The 38 rows other than byte 2 must equal the
items of `normal_tpsl_group` or `position_tpsl_group`; the arm-entry
`normalTpsl` rows take the first planned result as the parent's. The 2
rows with byte 2 must show tag 1.
Two model controls must miss: the inverted rest rule misses all 16
`normalTpsl` rows, and keeping the placed orders next to the error misses
the 4 failing `positionTpsl` rows.

## Results and limitations

Change types: non-ui

Test results: on base `b7aa881a8`, `verify.py` passed with 26 vectors and 7
of 7 controls rejected. The `tpsl_items` test passed 2 tests; see the
commit message for the full `action-dispatch` run. After the round-3
correction, on base `258f5236c`, `verify.py` passed with 28 vectors and 7 of
7 controls rejected (`verify.log`), and `tpsl_items` passed 2 tests. With
the reviewer's mutation (`Err(error) => items = vec![Err(error)],`) the
test fails on the consumed count, and with later children of a failed
group forced to tag 3 it fails on the new byte-1 vector. With the
parent-failure and empty-group runs, on base `fd1e2a6ad`, `verify.py` passed
with 40 vectors and 12 of 12 controls rejected (`verify.log`), and
`tpsl_items` passed 2 tests.

Proof of change: before this packet no handler result could carry tags 2 or
3 from a group, and the stores at `0x2c29a4d`, `0x2c29ee6`, `0x2c2b42f` and
`0x2c2b7fb` were listed as unmapped. The controls show that the items depend
on those target bytes.

Runtime logs: `verify.log` is the complete offline output. The node and
visor were not executed. No network, keys or chain actions were used.

- Counts: 3 consumers, 6 group tables, 6 direct tag-3 stores, 6 `xor al, 3`
  sites, 5 stores of word 0x6e, 4 emulated arms, 40 vectors and 12
  controls.
- Limit: the runs start from constructed frames inside `0x2c28f20`, not at
  its entry. Admission and margin are not part of these runs, and the
  arm-entry runs stop the parent at its placement: the successful parent
  path is run only from the `movzx`. `0x27881a0` and `0x22c1bb0`, which
  run before the parent placement, are hooks.
- Limit: the timed consumers are covered by the static census only. Their
  stores and `xor` sites have the same form, at different frame offsets.
- Limit: placement, the book functions and the cancel functions are
  hooks. Their effects on state are not modelled here.
- Answered: a failing `normalTpsl` parent gives its error alone and places
  no child; the 0x6e paths give the one 0x6e item.
- Unknown: whether placement writes values other than 0 and 1 at payload
  +0x51, and whether a staged row can carry tag 2.
- Unknown: what `0x27881a0` and `0x22c1bb0` build from the rows before the
  parent placement.
- No progress gate is requested.

Next question: how does `0x23dfa20` (perp) or `0x23df180` (spot) attach
the children to the resting parent (arguments: parent order ID from
payload +0x38, the children's IDs)? Interpreting it needs the book state it
reads; start from its FDE and the callers at the end of the child loops.
