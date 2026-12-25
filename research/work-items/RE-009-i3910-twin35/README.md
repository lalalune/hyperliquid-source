# RE-009 #3910 · Two shared Rust error destructors

Static Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. Neither the node nor the linked Rust probes ran.

## Result

The two strict-copy registrations were already **32/32 raw equal**.
[RE-001](../RE-001-node115-exact-copy-registration/README.md) adjusted a
linked operand of `0x14c5370` by the distance between functions and retained
its relocation row. Strict indices 1423 and 1424 each have one four-byte
field at offset 11. Both are direct tail jumps, with R_X86_64_PLT32 and
addend −4 in the objects. Neither is a GOT reference.

| Complete FDE | Compiled witness | Box size/alignment | Prior raw | Raw after | Masked bytes |
|---|---|---|---|---|---|
| `0x14c5380..0x14c5390` | ParseIntError | 64/8 | 16 | 16 | 4 → 0 |
| `0x14c5590..0x14c55a0` | SystemTimeError, independently MessageError<&str> | 72/8 | 16 | 16 | 4 → 0 |

No new code, raw bytes, metadata windows or first-party credit. Both IDs
retain Storage as the research allocation and `rust-core` as the shared
dependency. This does not establish exclusive ownership or a whole-ELF match.

## Why the two assignments differ

[probe.rs](probe.rs) retains a different concrete error in each link.
[objects.py](objects.py) follows the constructor's six-slot anyhow 1.0.86
ErrorVTable into the boxed Error and Display supertrait tables. Both
tables name the same drop function. The constructor's unwind path,
object_drop and object_drop_front all have a call to the same LazyLock
symbol that the 16-byte function tail-calls. This is checked as an ELF
section graph before opening the node. The glue tests the discriminant
at +8 against 2, returns on inequality, and otherwise advances to +16
and tail-jumps to the LazyLock destructor.

| Exterior route | Constructor | ErrorVTable | Boxed / Display | object_drop / object_drop_front |
|---|---|---|---|---|
| Line counter `0x1500e50` → `0x14ccb10` | `0x14cc300` | `0x63fa2e8` | `0x63f9ee8 / 0x63f9ec8` | `0x14cb6f0 / 0x14cbce0` |
| File mtime `0x15027d0` → `0x14cc830` | `0x14cc640` | `0x63fa288` | `0x63f9df8 / 0x63f9dd8` | `0x14cb660 / 0x14cbc90` |
| Borrowed message `0x150d640` → `0x14cbe40` | `0x14cbfc0` | `0x63fa1c8` | `0x63f9c90 / 0x63f9c70` | `0x14cb660 / 0x14cbc90` |
| Restore `0x15028f0` → `0x14cca10` | `0x14cbe80` | `0x63fa258` | `0x63f9f60 / 0x63f9f40` | `0x14cb740 / 0x14cbd30` |

[Prediction](prediction.json) verifies the upstream calls including the
line-count check at `0x1563bc0`, the timestamp consumer at `0x1549950`
and the restore owner at `0x44681e0`. Constructor shapes alone leave
5, 1, 6 and 5 candidates respectively. The three standard TypeIds
match the compiled downcast constants. The shlex TypeId differs,
`f13f1c223d692412e9a0a90e3250fa23` in the probe versus
`78fc1d8e208bf91ab0918070417f0274` in the node. The restore control
uses the unique 45-byte shell quoting failure and its Display method,
independent of that crate-specific identity.

The original `0x14c5370` handles 56-byte boxes including the restore quote
error. It has three Error/Display pairs. Each measured address has four
pairs with distinct downcast constants. Identical glue does not uniquely
identify the wrapped error. The shell helper `0x1535fd0` reaches
`0x153dd10` twice, and the line counter calls `0x150d950`. Their
literal branch would reach the borrowed-message constructor. All 26
indexed direct calls found to these two formatters pass an aligned
stack address in RSI, so the low-bit test skips that route. The
borrowed-message witness comes from a separate concrete caller. The
mtime witness is shared Foundation code. None of the three destructors
has a direct call or jump in the exterior indexed scan. Table references
establish static dispatch possibilities, without runtime reachability.

## Holdout and falsification

[predict.py](predict.py) withholds all three code bodies, index rows
and FDEs together before parsing the exterior index, with 0x55 and 0xcc
fills. Exterior function extents and 16-byte alignment independently
bracket the starts. Consecutive 20-byte compiler FDEs in increasing
PC order fit the gap between the FDEs of `0x14c4f20` and `0x14c5640`.
Both neighbors select the same CIE, equal to the object CIE.
All 60 FDE bytes and 24 search-row bytes match after prediction.

Six 316-byte LazyLock functions agree on all 268 bytes outside their
12 operand fields. The incoming calls in the identified constructor
and the two destruction callbacks independently select `0x1553950`.
[Controls](controls.json) rerun each route using the boxed addend and
constructor alone, then the Display addend and destructor callbacks
alone, poisoning the opposite addend and forbidding opposite call-field
reads. The routes share the upstream constructor and its table.
Eight more 16-byte shape matches outside the holdout use **four
different** LazyLock destinations. No address ordering or proximity
selects a child.

[Comparison](comparison.json) uses the full post-ThinLTO STT_FUNC
and applies the ordinary direct displacement at offset 11. The object
starts at 13/16 raw per function, 12/12 outside the field. All prior
linked bytes, the old compiler slice and the actual subjects are checked
only after the predictions. Ten wrong child assignments, 256 one-bit
code mutations and 56 index/FDE byte mutations fail. The probes also
reject a false TypeId, interior pointer, GOT field, competing callback
and exchanged sibling. [records.json](records.json) passes the existing
Storage reference checker. [message-record.json](message-record.json)
is an alternate witness for the second address, with no extra credit.

## Offline replay

Run from the repository root with pyelftools, Capstone and the captured
node available.

```sh
p=research/work-items/RE-009-i3910-twin35
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/proposal.py" > /tmp/twin35-proposal.json
bash "$p/replay.sh"
# Linux x86-64, rustc 1.95.0, Cargo dependencies already cached
nice -n17 bash "$p/replay.sh" --rebuild
```

The Linux build used one CPU, ThinLTO, eight CGUs, overflow checks,
the existing locked restore-words package, shlex 1.3.0 and tikv-jemallocator
0.6.0. See [build.log](build.log), [typed.log](typed.log),
[obj.log](obj.log), [references.log](references.log) and
[offline.log](offline.log). Compilation and graph extraction ran
on Linux. The ordinary checker consumed the eight probe objects of
each typed link and the static target locally. The optional rebuild
combines those stages and compares raw sections, relocation geometry,
standard TypeIds, CFI, predictions and references. Paths, object names
and local symbol hashes can vary across build roots. INPUTS.sha256
pins the build sources and readers at the verified snapshot.

[policy.py](policy.py) applies the unmodified RE-001 `search.refreshed`
and `check_refreshed` checks to an in-memory overlay of the strict shard.
[proposal.py](proposal.py) emits same-ID replacements for
`research/byte-windows/exact-copies.json`, including complete
[prior candidates](previous.json) and evidence pins. It writes no
registry. RE-001 keeps externally refreshed rows in this shard, and
its original strict records must retain their indices and original
source slices. See [policy.log](policy.log) for the two checks and
owner, extent, dependency and evidence controls.
