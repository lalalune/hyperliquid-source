# RE-007: node #115 batch margin-table IDs reach the asset record unchecked (0x2c43ef0 -> slot 0x64e7c20 -> 0x4477d00 stores the ID at record +0x18); the setter then panics in 0x38b5600 when exactly one of the old/new tables is empty

- Component ID: `risk` (task RE-007, acceptance issue #3916)
- Target release and full SHA-256: Linux x86-64 `hl-node` #115, 105,896,032 bytes,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Source commit / reference commit: repository base `8bf57d3d05`; no upstream source used
- Claim status: observations are instruction bytes, Capstone decodes, RELATIVE
  relocations, whole-`.text` rel32/RIP scans, panic `Location` records, and
  runs of target bytes in `tools/x86_115.py`, all re-derived by `verify.py`.
  Role names ("apply", "writer") are inferences.
- Scope included: where the pairs accepted by the six batch sites of
  [`RE-007-node115-margin-search-users`](../RE-007-node115-margin-search-users/)
  go; the three apply functions `0x2c43ef0`, `0x55a5d40`, `0x55a5b70`; the
  per-asset writer `0x4477d00` up to its first resolver call.
- Scope included (this revision): the tier comparison `0x38b5600` the setter
  calls next at `0x4477dae`, emulated on hand-built tables.
- Scope excluded: what `0x4477d00` does after `0x38b5600` returns (`0x3711460`,
  `0x3bcb350` and their callees); the error handlers `0x2c94f00` and
  `0x5630000`; which actions reach the batch sites; the asset-registration
  and snapshot writers of the same record field.

The search-users packet left open where the pairs that pass the batch check
are written. They go, unchanged, into the asset's 32-byte record at +0x18.
Nothing on this path tests the ID's value. ID 0, which every membership guard
skips, is stored like any other ID.

## Reproduce

Linux, Python 3.12.3, Capstone 5.0.7, NumPy 2.3.5, from the repository root
with the target materialized. No process is started from the target.

```sh
D=research/work-items/RE-007-node115-margin-table-id-apply
python3 "$D/verify.py"          # 0 problems, 64 anchors, 9+7+5 runs, 11/11 controls
sha256sum -c "$D/MANIFEST.sha256"
```

A full run takes about 25 s.

## Evidence

All addresses are link-time VAs. Claim letters match `verify.py`.

### C: census

- The writer `0x4477d00` has no direct caller. One RELATIVE slot holds it,
  `0x64e7c20`, and that slot's only users are the three apply functions
  (`0x2c43fa0` in `0x2c43ef0`, `0x55a5df0` in `0x55a5d40`, `0x55a5c20` in
  `0x55a5b70`).
- No slot holds an apply function. Their direct callers are exactly the six
  batch sites:

| Apply | Callers (site in FDE) | Dex Vec in the first argument |
| --- | --- | --- |
| `0x2c43ef0` (456 B) | `0x2c44843` in pair check `0x2c440c0`; `0x28d44e8` in registration loop `0x28cd7a0` | +0x7c0 |
| `0x55a5d40` (456 B) | `0x55a6693` in `0x55a5f10`; `0x539e3cd` in `0x5397b50` | +0x1330 |
| `0x55a5b70` (456 B) | `0x55a6ed3` in `0x55a6750`; `0x53935ad` in `0x538cd30` | +0x7c0 |

### H: hand-off

The pair check calls the apply only after its loop has run out
(`0x2c4481e..0x2c44843`): the first argument is its own second argument,
saved at `0x2c4416a` and reloaded into `r13` at `0x2c44779`/`0x2c447b9`, and the
second is the 16-byte pair vector moved from `[rsp+0x20]`. Tag `0x1a2` follows
(`0x2c4484d`). The registration loop's exhausted exit does the same with its
vector at `[rsp+0x310]` (`0x28d44c2..0x28d44e8`). A miss returns before the
apply, so a batch with a missing ID applies nothing.

### D: dispatch in the apply

For each pair (`asset` at +0, `ID` at +8): the dex index is `asset / 10000`
(multiply by `0x346dc5d63886594b`, shift 11: `0x2c43f54..0x2c43f64`). It must
be below the dex count (`[arg+0x7d0]`; `jae 0x2c4404c`), otherwise the apply
panics through `Result::unwrap` on an error tagged `0x156` ("called
`Result::unwrap()` on an `Err` value", Location
`l1/src/dex_registry/clearinghouses.rs:17:33`). The dex row is
`[arg+0x7c8] + index * 0x510`, the same 0x510-byte rows the selector
`0x446b3f0` returns. Slot `0x64e7c20` is called with (out, row, asset, ID)
(`0x2c43f87..0x2c43fa0`). A result other than `0x1a2` goes to `0x2c94f00` and
the loop continues (`0x2c43fa6..0x2c4401a`).

### W: the writer

`0x4477d00` (2,407 B) splits `asset` into dex `asset / 10000` and index
`asset % 10000` (`0x4477d16..0x4477d34`). It requires the dex to equal
`[row+0x50]` and the index to be below `[row+0x10]`; otherwise it panics
through `Option::unwrap` (`0x44785f4`, slot `0x64df830`, Location
`l1/src/perp_meta.rs:163:38`, the same location `position_risk.rs` cites for
its asset lookup). Then it reads the old ID from `[[row+8] + index * 32 + 0x18]`
into `r14d` and stores the new ID there (`0x4477d6c`, `0x4477d71`). It loads
the resolver `0x3c43150` from slot `0x64e6dc0` and calls it on the old ID
(`0x4477d8a`, `0x4477d8d`), then on the new ID (`0x4477da3`, `0x4477da5`), then
calls `0x38b5600` with both views (`0x4477dae`).

### Emulation

Apply functions, run from their entry with the drop glue `0x44e0810` as real
code and the per-asset slot, free, the panic slot and the error handler
stubbed. Two dexes; all three apply functions give the same results:

| Pairs (asset, ID) | Per-asset calls (dex, asset, ID) | Result |
| --- | --- | --- |
| (0, 0), (1, 49), (10000, 50), (10001, `u32::MAX`) | (0, 0, 0), (0, 1, 49), (1, 10000, 50), (1, 10001, `u32::MAX`) | returns |
| (5, 0) failing with tag `0x157`, (10002, 60) | both | returns; the error handler got the `0x157` result once |
| (0, 0), (20000, 7) | (0, 0, 0) | panics on dex 2 after the first pair was applied |

Writer head, run from its entry until it reaches the first resolver call at
its own frame level. Dex 1 row with three records whose IDs are 7, 60 and 0:

| Asset | ID | Result |
| --- | --- | --- |
| 10000 | 0 | stored: IDs 0, 60, 0; resolver called with the row and old ID 7 |
| 10001 | 49 | stored: 7, 49, 0; old ID 60 |
| 10002 | 50 | stored: 7, 60, 50; old ID 0 |
| 10000 | `u32::MAX` | stored: `u32::MAX`, 60, 0 |
| 10001 | 1 | stored: 7, 1, 0 |
| 10003 | 0 | `Option::unwrap` panic, nothing written |
| 3 | 0 | `Option::unwrap` panic (dex 0 is not this row's dex 1), nothing written |

In each stored run, only bytes 0x18..0x1c of the addressed record change.

Comparison `0x38b5600` (873 B, `0x38b5600..0x38b5969`), run from its entry with
the four leverage folds, the range helper and the tree iterator (`0x37c1b60`,
`0x37c0890`, `0x37c0bf0`, `0x37c0de0`, `0x3cd80d0`, `0x37c9030`, `0x4550ee0`) as
real code and the panic slot `0x64df830` hooked. It reads each view's tier
storage at `+0x10`; each is a flat tier VecDeque (`[cap, ptr, head, len]`) of
40-byte rows (key at `+0`, leverage byte at `+0x20`, read at `[rdx+0x18]`):

| New rows (key, lev) | Old rows (key, lev) | Result |
| --- | --- | --- |
| `(0, 5)` | `(0, 5)` | 0 |
| `(0, 6)` | `(0, 5)` | 1 (new leverage higher) |
| (empty) | (empty) | 0 |
| (empty) | `(0, 5)` | panic: `Option::unwrap` on `None` |
| `(0, 5)` | (empty) | panic: `Option::unwrap` on `None` |

These reproduce the comparison's documented 0/1 results and show that a single
empty table reaches `core::option::unwrap_failed` (margin_table.rs:145:105).

Inferences: `0x4477d00` is a `perp_meta.rs` setter of an asset's margin-table
ID. Because the batch sites check membership only for IDs of at least 50, a
batch can set any asset to ID 0..=49. The setter stores the ID at `+0x18`
before any value check, then resolves the old and new tables and calls the
comparison `0x38b5600` unconditionally at `0x4477dae`. For ID 0 the new table
is the empty built-in table
([`RE-007-node115-margin-search-users`](../RE-007-node115-margin-search-users/) Q),
so the setter panics inside `0x38b5600` whenever the asset's current (old)
table is non-empty -- and symmetrically when a non-empty table is set over an
asset currently at ID 0. The ID is already stored at `+0x18` when the panic
fires. This moves the ID-0 panic from "not traced" to established: it occurs in
`0x38b5600` (margin_table.rs:145:105), not at the later `first_tier` location.

## Implementation and comparison

No Rust changes in this packet. The established semantics (store the ID
unchecked; panic on a foreign dex or an out-of-range index; resolve the old and
new tables) are not yet modelled in `src/clearinghouse`, which has no asset
record type with this field. No compiled function is compared with the
target, and no byte window is claimed.

## Results and limitations

`verify.py` checks 64 anchors (60 instruction texts, the twins' dex-Vec
loads among them, and 4 slot uses), the writer and apply census, two panic Locations and
the unwrap message, 9 apply runs, 7 writer runs and 5 comparison runs. It
rejects 11 of 11 controls, each by its own problem, with the target identity
pinned for image controls:

- one flipped byte per claim group (H, D, W, E): the anchor at that VA;
- a planted direct call to the writer in `0x297c430`: "writer reached otherwise";
- a planted call to `0x2c43ef0` in `0x55a5f10`: "apply callers of 0x2c43ef0";
- under emulation: the writer's store moved to +0x1c; the apply's dex bound
  inverted; the apply passing the asset's low dword as the ID; the comparison's
  covering-row leverage read moved so equal tables no longer return 0
  (`0x37c1b93`); a fold's row-leverage read moved so a higher new table no
  longer returns 1 (`0x37c093b`).

No acceptance gate changes.

Remaining unknowns:

- The comparison `0x38b5600` is now emulated (claim E): it returns 0 when the
  tables agree, 1 when the new table's leverage is higher, and panics when
  exactly one table is empty. So an empty new table (ID 0) over a non-empty old
  one panics here, in `0x38b5600`, before the later callees -- not at the
  update-leverage `first_tier` location. Still untraced: `0x3711460`,
  `0x3bcb350` and the callees that run when `0x38b5600` returns (both tables
  empty, or both non-empty), and whether that path reaches a `first_tier` panic
  or a leverage clamp. The "lower"/result-2 fold is not exercised by these
  single-row cases.
- What `0x2c94f00`/`0x5630000` do with a failed per-asset result.
- The other writers of record +0x18: asset registration `0x3c42130`
  (`[params+0x30]`, stored at `0x3c422bc..0x3c422f9`) and the snapshot
  loaders. Their ID decoders are not traced.
