# RE-007: node #115 custom-margin-map search users are read-only tests that IDs below 50 skip

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: repository base `2502d0975`; no upstream source used
- Claim status: observations are instruction bytes, Capstone decodes, RELATIVE
  relocations, whole-`.text` rel32 scans, reaching definitions over decoded
  control flow, and runs of target bytes in `tools/x86_115.py`. All are
  re-derived by `verify.py`. Role names ("query", "pair check", "registration
  loop") are inferences and are marked as such.
- Scope included: the seven users of the custom-map search `0x4556c50` that
  [`RE-007-node115-margin-table-registration`](../RE-007-node115-margin-table-registration/)
  left unclassified; the ID guard in front of each of them and of rule 5 in
  `0x3c42130`; the 0x16a miss payload at every membership site; the selector
  `0x446b3f0`; an end-to-end emulation of the margin-table query `0x297c430`;
  emulations of the three pair checks and the three registration-loop windows.
- Scope excluded: which actions or requests the pair-check and
  registration-loop functions serve; what they do with the pairs they collect;
  the decoders of the IDs they test; the tree search `0x35bf500`; the
  selector's drop and panic bodies beyond the paths run.

The registration packet showed that registration stores only validated
tables. It left two items open: whether any of the ten users of the shared
search `0x4556c50` mutates the custom map, and what the selector `0x446b3f0`
returns. Both are closed here. Seven users are read-only membership tests, and
the selector returns a 0x510-byte row of its list. Every membership test sits
behind the same guard, so IDs below 50 (0 included) are never checked against
the map.

**Correction (review of `50f8093e4`).** The first version of this packet said
every membership site writes tag `0x16a` with the tested ID on a miss. That
holds only for the query `0x297c430` and rule 5 in `0x3c42130`. The three pair
checks and the three registration loops write the ID of the pair accepted just
before the miss, and on a first-pair miss a value the function never sets
(section L). The old `M` anchors checked instruction text only, not where the
stored value comes from. Sections M, L and D below replace the old M row of the
table; `check_table_id`'s `Err(id)` now models only the two per-ID sites.

## Reproduce

Linux, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5, rustc 1.95.0, from the
repository root with the target materialized. No process is started from the
target.

```sh
D=research/work-items/RE-007-node115-margin-search-users
python3 "$D/verify.py"          # 0 problems, 98 anchors, 10 sites, 5+10+21+21 runs, 18/18 controls
python3 "$D/verify.py" --rust   # the vector block in the Rust test
sha256sum -c "$D/MANIFEST.sha256"
CARGO_TARGET_DIR=work/target/risk-exchange cargo test --offline --locked \
  --manifest-path src/clearinghouse/Cargo.toml --test margin_table_ids
```

A full run takes about 22 to 40 s with a 1.3 GB peak.

## Evidence

All addresses are link-time VAs. Claim letters match `verify.py`.

### U: the ten users

The rel32 scan finds exactly ten calls to `0x4556c50`:

| Site | FDE (bytes) | Role |
| --- | --- | --- |
| `0x297c5ac` | `0x297c430` (556) | query (classified here) |
| `0x2c4439f`, `0x55a61ef`, `0x55a6a2f` | `0x2c440c0`, `0x55a5f10`, `0x55a6750` (2,111 each) | pair check (classified here) |
| `0x28d3e2a`, `0x5392ef0`, `0x539dd10` | `0x28cd7a0`, `0x538cd30`, `0x5397b50` (45,860; 44,573; 44,573) | registration loop (classified here) |
| `0x3c42437` | `0x3c42130` | asset-registration rule 5 (earlier packet) |
| `0x3c42c48` | `0x3c42880` | custom insert (registration packet B2) |
| `0x3c4322c` | `0x3c43150` | resolver |

### G, A: guard and argument

At each of the eight membership sites, the ID is compared with 50 before the
test. Below 50, the branch lands directly on the site's hit target
(`below_50` in `records.json`), so the search never runs.

| Site | Guard | Map argument | Miss tag |
| --- | --- | --- | --- |
| `0x297c5ac` | `cmp ebp, 0x32` / `jae` at `0x297c476` | `lea rdi, [rsi + 0x30]` (`0x297c5a5`); `rsi` is the name lookup's result (`0x297c46e`) | `0x297c5c1` |
| `0x2c4439f` (twins: guards `0x55a61a2`, `0x55a69e2`) | `cmp r12d, 0x32` / `jb` at `0x2c44352` | `add r14, 0x30` (`0x2c44390`; twins `0x55a61e0`, `0x55a6a20`) | `0x2c44713` (twins `0x55a6563`, `0x55a6da3`) |
| `0x28d3e2a` (twins: guards `0x5392e92`, `0x539dcb2`) | `cmp r14d, 0x32` / `jb` at `0x28d3dcc` | `[rsp+0x230]` (twins `+0x218`), written as `[rsp+0x18] + 0x30` at `0x28d3c4c..0x28d3c55` (twins `0x5392d1b`, `0x539db3b`) | `0x28d58d7` (twins `0x539496d`, `0x539f78d`) |
| `0x3c42437` | `cmp r13d, 0x32` at `0x3c4226b` | `lea rdi, [r15 + 0x30]` (`0x3c4242e`) | `0x3c42445` |

`verify.py` takes each site's hit and miss targets from the branch on the
search's `rax` result. Every miss writes tag `0x16a`; the payload dword at +4
depends on the site (M, L).

### M: the per-ID sites report the tested ID

- Query `0x297c430`: `ebp` is compared with 50 at `0x297c476` and stored as the
  payload at `0x297c5bd`. Its only definition reaching either point is
  `0x297c44d`.
- Rule 5 in `0x3c42130`: `r13d` is compared at `0x3c4226b`, stored as the
  search key at `0x3c42266`, and stored as the payload at `0x3c4244b`
  (`mov [r14+4], r13d`). Its only definition reaching the compare or the store
  is `0x3c42261`.

### L: the batch sites report the previous accepted ID

The pair checks and the registration loops run over a batch of (name, ID)
pairs: a flat `VecDeque` of 32-byte elements with the ID at +0x18, or a
`BTreeMap` walked by `0x2445350`/`0x51dcbd0` with the value at node + 0x110.

- Pair check `0x2c440c0`: the loop latch `0x2c44190` runs `mov r13d, r12d`
  (`0x2c44195`), then the next element's ID is loaded into `r12d`
  (`0x2c441f7` flat, `0x2c4423e` tree). The guard (`0x2c44352`) and the search
  key (`0x2c4434a`) use `r12d`, and the accepted pair is pushed with `r12d`
  (`0x2c443d4`). The miss stores `r13d` (`0x2c44718`). The latch is reached
  only by the back-edges after a push (`0x2c443e9`, `0x2c443fc`); the first
  entry jumps past it (`0x2c44183 jmp 0x2c44198`). The twins match (latches
  `0x55a5fe5`, `0x55a6825`; stores `0x55a6568`, `0x55a6da8`).
- Registration loop in `0x28cd7a0`: after the push of an accepted pair
  (`0x28d3c72`), `0x28d3c8a` stores its ID to `[rsp+0x200]`; the next ID is
  then loaded into `r14d` (`0x28d3d0e` flat, `0x28d3d61` tree) and tested
  (`0x28d3dc4` key, `0x28d3dcc` guard). The miss block reads `[rsp+0x200]`
  (`0x28d58dc`) into the payload (`0x28d58e3`). The window is entered at
  `0x28d3c4c`, whose `jmp 0x28d3ca0` (`0x28d3c5d`) skips the store. The twins
  match (stores `0x5392d50`, `0x539db70`; reads `0x5394972`, `0x539f792`).

D, reaching definitions (`payload_sources` in `records.json`):

- In each pair check, the definitions of `r13` reaching the payload store are
  the latch copy and the function entry (the caller's `r13`), and nothing
  else; the FDE has no indirect jump.
- In each registration loop, the definitions of the dword `[rsp+0x200]`
  reaching the payload read, inside the loop window plus the miss block, are
  the post-push store and the value the slot held when the window was entered.
  The window has no other entry: no direct jump from outside it, no target of
  the FDE's five jump tables (236/240/236 targets, read conservatively), and no
  indirect jump inside it. The slot is also written by 15, 14 and 14 other
  instructions elsewhere in the three FDEs (`slot_writes_elsewhere`; it holds
  other values before the loop), so a first-pair miss reports whatever that
  earlier code left. The store test counts any memory destination operand,
  because Capstone 5 marks the store `movq qword ptr [rsp + 0x200], xmm0`
  (`0x28cdd10`) as a read.

Emulation (target code in `tools/x86_115.py`). Pair checks run from their
entry with the real search; the `':'` searcher (no `':'` found), the two name
lookups (slots `0x64e6a68`, `0x64e69b8`), Vec growth (`0x64e6b90`) and free are
stubbed, the caller's `r13` is `0x13131313dead0d13`, and the call that
receives the accepted pairs (`0x2c43ef0`, `0x55a5d40`, `0x55a5b70`) is
recorded. Registration loops run from the window start with a planted frame
(`[rsp+0x200] = 0x5eed0200`) until they leave the window at their own frame
level. Each map is flat. All six sites give the same result:

| Pairs (ID) | Map | Result |
| --- | --- | --- |
| 7, 51 | {50} | `0x16a`, payload 7 |
| 51 | {50} | `0x16a`, payload `0xdead0d13` (pair checks) or `0x5eed0200` (loops): the planted value |
| 50, 60 | {50} | `0x16a`, payload 50 |
| 49, 50, `u32::MAX` | {50} | `0x16a`, payload 50 |
| 60, 7, 61 | {60} | `0x16a`, payload 7 |
| 0, 50 | {50} | passed; both pairs, ID 0 included, go on in order |
| 0 | {} | passed without a search |
| 0, 51 | {50} | `0x16a`, payload 0: the accepted ID 0 latched as the previous ID |
| 50, 0, 51 | {50} | `0x16a`, payload 0 |
| 1, 0, 52 | {50} | `0x16a`, payload 0 |

With the payload source swapped to the tested ID (`r13d` to `r12d` at
`0x2c44718`; `[rsp+0x200]` to `[rsp+0x2e0]` at `0x28d58dc`) the payload becomes
51 for the first row, which `verify.py` rejects. On a pass, each pair check
calls `0x2c43ef0` (twins `0x55a5d40`, `0x55a5b70`) with its first argument
unchanged and the vector of 16-byte (lookup result, ID) pairs.

### R: no user changes the map

- R1. On every path from each hit target, the search's index output `rdx` is
  overwritten before it is read. That includes callees reached while it is
  live, walked three calls deep (`walked_callees` in `records.json`). No path
  leaves its FDE, and no indirect jump or call is left open. So the eight sites
  use only the found/missing flag.
- R2. No membership-site FDE calls a writer of the map's storage directly:
  the flat or tree entry insert (`0x4549c40`, `0x3709ea0`), the flat-to-tree
  conversion `0x387e910`, the three ID-map builders, the seed `0x3c41b70` or
  its copy `0x38b4cb0`. The three registration-loop FDEs reach one writer
  through a slot: the custom insert `0x3c42880` through `0x64e6b20`. That slot
  has exactly the seven registration users, which run the validator first
  (registration packet B1).
- R3. `0x4556c50` has no instruction that writes memory.

### S: the selector

`0x446b3f0` tests `rsi < [rdi+0x10]` (`0x446b3f5`, `jae` to the panic arm)
and returns `[rdi+8] + rsi * 0x510` (`0x446b3fb`, `0x446b402`, `0x446b414`).
Its calls are the drop glue `0x44e0810`, unwind resume, and the slots
`0x64df4c0` and `0x64df6a0` (the out-of-bounds panic call at `0x446b440`). The three shape-A
registration calls pass index 0 with `base + 0x7c0` (`0x28cf71f`,
`0x538ed43`) or `base + 0x1330` (`0x5399b63`).

Emulated with the real drop glue on a list of length 3: indexes 0 and 2 return
row offsets 0 and `0xa20`. Index 3, and lengths 0 and 1 with indexes 0 and 1,
reach the panic slot. No heap byte changes in any run, and the caller's frame
is unchanged in each run that returns.

### Q: the margin-table query `0x297c430`, emulated

The query, the resolver `0x3c43150` and the search `0x4556c50` run as target
code. The name lookup (slot `0x64e6a68` -> `0x446af70`) is stubbed to return
tag `0x1a2` and a store. The final copy (slot `0x64e6dc8`) is stubbed to record
the resolved view. The store holds a flat map with IDs {50, 60}, then an empty
one:

| Map | IDs | Search ran | Result |
| --- | --- | --- | --- |
| {50, 60} | 0, 1, 7, 49 | no | `0x1a2`, built-in row `0x64fb8f0 + 32 * ID`, store's +0x58 word |
| {50, 60} | 50, 60 | yes | `0x1a2`, the map entry for that ID |
| {50, 60} | 51, `u32::MAX` | yes | `0x16a` with the ID; the resolver does not run |
| {} | 0 | no | `0x1a2`, built-in row 0 |
| {} | 50 | yes | `0x16a` with 50 |

The name lookup receives `base + 0x1330` in every run.

Inference: `0x297c430` looks up a dex by name, then returns the margin table
for an ID, so it is a read-only query. ID 0 is answered with the empty
built-in table. After a hit, the pair-check functions store `r15` into
16-byte elements (`0x2c443c4..0x2c443d0`, P). The registration loops grow a
vector at `rsp + 0x310` (`0x28d3e40`, `0x28d3e4e`). Which actions they belong
to (for example `setMarginTableIds`) is not established here. Inference: the
batch sites validate every pair before any is applied, so a miss leaves the
earlier pairs unapplied; whether that holds for the registration loops past
their window is not checked.

## Implementation and comparison

`src/clearinghouse/src/margin_table_registration.rs` has
`FIRST_CUSTOM_TABLE_ID` (50), `TABLE_ID_NOT_FOUND_TAG` (`0x16a`),
`check_table_id` (the per-ID sites: `Err(id)`) and, since the correction,
`check_table_ids_in_order` (the batch sites: `Err(Some(previous accepted ID))`,
or `Err(None)` when the first pair misses). `verify.py` binds the constants to
the guard immediates and miss tags it decodes. `margin_resolver.rs` is
unchanged. `src/clearinghouse/tests/margin_table_ids.rs` replays the ten
emulated query results through `check_table_id` and `resolve`, and the ten
batch cases on which all six batch sites agree through
`check_table_ids_in_order` (three of them -- `0,51`; `50,0,51`; `1,0,52` --
pin `Err(Some(0))`, an accepted ID 0 latched as the previous ID before a later
miss, which distinguishes it from a first-pair `Err(None)`). `verify.py` regenerates the vector block and
compares it byte for byte. A further test checks IDs 0..=49, 50, 51, 59, 60, 61
and `u32::MAX` against flat, tree and empty maps. With the model's first
custom ID set to 0 the query test fails; with the batch model returning the
missing ID the batch test fails. No compiled function is compared with the
target, and no byte window is claimed.

## Results and limitations

`verify.py` checks 98 anchors, the ten-user census, eight guard successors,
eight hit-path walks, eight call sets, the search's stores, the selector's
call set, the insert slot's users, the payload sources of all eight sites,
5 selector runs, 10 query runs, 21 pair-check runs and 21 loop-window runs. It
rejects 18 of 18 controls, each by the problem it targets. Static controls
are checked with the target identity pinned, so the digest check cannot
reject them; with `problems_in` reduced to the digest check, all 11 static
controls pass unrejected, and without the D check the two D controls do.

- one flipped byte per claim group (G, A, M, L, P, S, Q): the anchor at that VA;
- a planted `0x4549c40` call in `0x2c440c0`: "FDE calls a map writer directly";
- a planted read of `rdx` at the hit target `0x2c443ad`: "index used on the hit path";
- the pair-check entry jump retargeted onto the latch (`0x2c44184` = `0x0b`)
  and the loop key store retargeted to `[rsp+0x200]` (`0x28d3dc8`): the
  reaching-definitions checks;
- under emulation, one part each: the query guard immediate set to 0, the
  selector bound inverted, and the payload source swapped to the tested ID in
  `0x2c440c0` and in the `0x28cd7a0` loop;
- a changed emulated query result, a changed pair-check payload and a changed
  guard immediate against the Rust binding.

No acceptance gate changes.

Remaining unknowns:

- The writers of an asset's table ID. The guard means any ID below 50 that
  reaches the pair checks, the registration loops or rule 5 is accepted
  unchecked; the emulated pair checks pass ID 0 on to `0x2c43ef0`. Whether a
  decoder accepts 0 there, and what `0x2c43ef0` and its slot `0x64e7c20` write,
  is not traced.
- The first-pair payload is whatever the caller left in `r13` or the frame
  slot held; it is not modelled beyond `Err(None)`. The loop-window analysis
  assumes the window's callees write only through the frame addresses passed
  to them (`frame_escapes_in_window`: `rsp+0x20`, `+0x130`, `+0x2e0`/`+0x370`,
  `+0x310`/`+0x2f0`); none is at or just below `0x200`, but callee write sizes
  are not derived.
- The frame slot read by the registration loops (`[rsp+0x230]`/`[rsp+0x218]`)
  has four other writes in each function (`loop_slot_writes` in
  `records.json`). Only the write in the loop region is anchored. Reaching
  definitions were not computed, so `[rsp+0x18] + 0x30` as the map is an
  inference. The tree arm reads `[rsp+0x18] + 0x38` as its root (`0x28d3de9`, `0x28d3dee`).
- References computed at run time and indirect jumps outside the walked paths
  are not counted.

Next question: do the decoders of `RegisterAssetRequest.marginTableId` (read
as `[params+0x30]` by `0x3c42130`) and of the `setMarginTableIds` pairs accept
ID 0? Where do the pairs collected at `0x2c443d0` and `rsp + 0x310` get
written into the asset records? Start from the users of the 32-byte
name-record field +0x18.
