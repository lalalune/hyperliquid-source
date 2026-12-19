# RE-004 #3913 · FeeTracker cleanup and its JSON reader

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static offline analysis. One fees window [0x3f3c160, 0x3f3c733).
The scope is the destructor. The reader itself remains open.

## Observations and layout hypothesis

The .text extent has FDE 0x127bc94. The direct-call scan finds nine
sites in three FDEs. The call at 0x40ee249 in 0x40ebcb0 links this
cleanup to the JSON reader. [offline.log](offline.log) gives all sites.

| Offset | Evidence | Inferred owner |
|---|---|---|
| 0 | 0x3f3c171 calls 0x3f3b5c0 | FeeSchedule |
| 0x158 | 0x3f3c176 loads the root, 0x3f3c1e6 advances the tree | Unrewarded users |
| 0xb0 | 0x3f3c1f3 forms the map address, 0x3f3c276 advances by 256 | IndexMap of 224-byte fee user states |
| 0xf8 | 0x3f3c309 calls 0x458fc90 and 0x3f3c31a multiplies capacity by 104 | Referrers |
| 0x118 | The two tree paths call 0x3904b80 at 0x3f3c47d and 0x3f3c4ca | Code to user |
| 0x138 | 0x3f3c4d9 loads capacity and 0x3f3c5bc multiplies by 56 | Collected builder fees |

[tracker.rs](tracker.rs) uses the [schedule and referrer types](../RE-004-fees-schedule-drop/model.rs)
and a projection of the [typed state readers](../RE-001-node115-state-json-readers/harness/l/src/trackers.rs).
The layout assertions check every offset in the table except the first,
which is established by the initial call using the incoming pointer.
Only the drop-relevant structure is tested. Scalar names, signedness and
the original Rust type identities cannot be recovered from drop glue alone.
The set and map consumers in the probe provide compilation context.
They are not proposed node entry points.

## Compiled comparison

[build.log](build.log) records two independent rustc 1.95.0 ThinLTO
builds with overflow checks, eight codegen units and import limit 100.
The model uses the repository's locked IndexMap, chrono and jemallocator
dependencies. Neither the probe binary nor any captured code runs.
The post-LTO STT_FUNC gives 1,349/1,491 raw equal bytes. Applying S+A-P
to 38 four-byte RELA fields with addend -4 gives exact equality. No other
mask. [bodies.bin](bodies.bin) stores the unlinked symbol. [census.json](census.json)
records target bytes, symbol bindings, direct callers, FDE, CIE, personality
and LSDA 0x314c30. Unwind instructions and emitted LSDA bytes agree.

The GOT entries for release, panic during cleanup and addition overflow
resolve by RELATIVE to 0x635de30, 0x1680cab and 0x1681da0. The two
hashbrown locations at 0x647a820 and 0x647a910 agree on the raw/mod.rs
suffix and source positions (2489,9) and (169,43). The compiled path is
91 bytes here and the target path is 69 bytes. Destinations are observed
linkage hypotheses. No full data equality is implied.

Seven supporting functions place in the same builds across 46 fields,
including the schedule destructor and both the IndexMap and bucket vector
cleanup. Their bodies, bindings and target bytes are preserved without
additional credit. Two 938-byte tree helpers still differ outside their
fields. Five more callees have different sizes. In particular the deque
at 0x458fc90 gives 2,061 vs 825 bytes here, though the separate
[schedule build](../RE-004-fees-schedule-drop/) places it at import limit
65. That limit in this larger build produces only 1,185 bytes for the
parent. The two results do not establish one matching linked build.

## Exclusions and replay

Scanning indexed starts for the complete extent outside relocation fields
finds two additional copies at 0x3029470 and 0x3d0cbb0. Both require six
changed direct destinations, including the two corresponding schedule
copies. Keeping the original bindings fails for each. Neither is registered.
The replay also rejects 11,928 one-bit mutations, 38 moved destinations,
two shifted starts and three corruptions of unwind information.
Unit tests check the allocation strides and drop populated trackers
with both map variants and opposite nesting for builder rows.

From the repository root with Python 3.12, Capstone and pyelftools installed,

```sh
set -eo pipefail
p=research/work-items/RE-004-fees-tracker-drop
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 -B "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Use `census.py --write` to regenerate the comparison.
`python3 -B "$p/register.py"` applies the existing census registrar
and routes this window to fp-fees. Follow with `make catalogue`.
The component denominator, transitive calls, data and whole-ELF identity
remain incomplete. No gate changes.
