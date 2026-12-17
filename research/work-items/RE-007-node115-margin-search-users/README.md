# RE-007: node #115 custom-margin-map search users are read-only tests that IDs below 50 skip

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: repository base `2502d0975`; no upstream source used
- Claim status: observations are instruction bytes, Capstone decodes, RELATIVE
  relocations, whole-`.text` rel32 scans, and runs of target bytes in
  `tools/x86_115.py`. All are re-derived by `verify.py`. Role names ("query",
  "pair check", "registration loop") are inferences and are marked as such.
- Scope included: the seven users of the custom-map search `0x4556c50` that
  [`RE-007-node115-margin-table-registration`](../RE-007-node115-margin-table-registration/)
  left unclassified; the ID guard in front of each of them and of rule 5 in
  `0x3c42130`; the selector `0x446b3f0`; an end-to-end emulation of the
  margin-table query `0x297c430`.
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

## Reproduce

Linux, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5, rustc 1.95.0, from the
repository root with the target materialized. No process is started from the
target.

```sh
D=research/work-items/RE-007-node115-margin-search-users
python3 "$D/verify.py"          # 0 problems, 76 anchors, 10 sites, 5+10 runs, 12/12 controls
python3 "$D/verify.py" --rust   # the vector block in the Rust test
sha256sum -c "$D/MANIFEST.sha256"
CARGO_TARGET_DIR=work/target/risk-exchange cargo test --offline --locked \
  --manifest-path src/clearinghouse/Cargo.toml --test margin_table_ids
```

A full run takes 15 to 31 s with a 1.3 GB peak.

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

### G, A, M: guard, argument, miss

At each of the eight membership sites, the ID is compared with 50 before the
test. Below 50, the branch lands directly on the site's hit target
(`below_50` in `records.json`), so the search never runs.

| Site | Guard | Map argument | Miss |
| --- | --- | --- | --- |
| `0x297c5ac` | `cmp ebp, 0x32` / `jae` at `0x297c476` | `lea rdi, [rsi + 0x30]` (`0x297c5a5`); `rsi` is the name lookup's result (`0x297c46e`) | `0x297c5bd`: ID to `[rsp+4]`, tag `0x16a` (`0x297c5c1`) |
| `0x2c4439f` (twins: guards `0x55a61a2`, `0x55a69e2`) | `cmp r12d, 0x32` / `jb` at `0x2c44352` | `add r14, 0x30` (`0x2c44390`; twins `0x55a61e0`, `0x55a6a20`) | `0x2c4470e`: `0x16a` at +0 (`0x2c44713`), `r13d` = ID (`0x2c44195`) at +4; twins: tag at `0x55a6563`, `0x55a6da3` |
| `0x28d3e2a` (twins: guards `0x5392e92`, `0x539dcb2`) | `cmp r14d, 0x32` / `jb` at `0x28d3dcc` | `[rsp+0x230]` (twins `+0x218`), written as `[rsp+0x18] + 0x30` at `0x28d3c4c..0x28d3c55` (twins `0x5392d1b`, `0x539db3b`) | `0x28d58d2`: `0x16a` (`0x28d58d7`), ID from `[rsp+0x200]` (`0x28d3c8a`, `0x28d58e3`) at +4; twins: tag at `0x539496d`, `0x539f78d` |
| `0x3c42437` | `cmp r13d, 0x32` at `0x3c4226b` | `lea rdi, [r15 + 0x30]` (`0x3c4242e`) | `0x16a` (`0x3c42445`) |

`verify.py` takes each site's hit and miss targets from the branch on the
search's `rax` result.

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
to (for example `setMarginTableIds`) is not established here.

## Implementation and comparison

`src/clearinghouse/src/margin_table_registration.rs` gains
`FIRST_CUSTOM_TABLE_ID` (50), `TABLE_ID_NOT_FOUND_TAG` (`0x16a`) and
`check_table_id`. `verify.py` binds the constants to the guard immediates and
miss tags it decodes. `margin_resolver.rs` is unchanged. The new test
`src/clearinghouse/tests/margin_table_ids.rs` replays the ten emulated query
results through `check_table_id` and `resolve`. `verify.py` regenerates its
vector block and compares it byte for byte. A second test checks IDs 0..=49,
50, 51, 59, 60, 61 and `u32::MAX` against flat, tree and empty maps. With the
model's first custom ID set to 0, the vector test fails. No compiled function
is compared with the target, and no byte window is claimed.

## Results and limitations

`verify.py` checks 76 anchors, the ten-user census, eight guard successors,
eight hit-path walks, eight call sets, the search's stores, the selector's
call set, the insert slot's users, 5 selector runs and 10 query runs. It
rejects 12 of 12 controls:

- one flipped byte per claim group (G, A, M, P, S, Q);
- a planted `0x4549c40` call in `0x2c440c0`;
- a planted read of `rdx` at the hit target `0x2c443ad`;
- the query guard immediate set to 0, under emulation;
- the selector bound inverted, under emulation;
- a changed emulated result and a changed guard immediate against the Rust binding.

No acceptance gate changes.

Remaining unknowns:

- The writers of an asset's table ID. The guard means any ID below 50 that
  reaches the pair checks, the registration loops or rule 5 is accepted
  unchecked. Whether a decoder accepts 0 there, and which code stores the
  checked pairs, is not traced.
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
