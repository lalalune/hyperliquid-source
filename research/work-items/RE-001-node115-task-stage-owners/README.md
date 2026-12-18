# RE-001 #3929 | Which task cleanup functions belong in node-runtime?

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF VAs, with exclusive ends in [records.json](records.json).
Static analysis only. No captured binary or probe runs.

## Evidence

Two entries in the [eight-component member list](../RE-001-node115-heartbeat-config/members.tsv.gzip)
share a 47-byte compiler body. The same fixed bytes occur in exactly
two of the 127 full FDEs of that length. The two jumps at offset 15
lead to different nested result destructors. A second pair of 47-byte
functions reverses the order of the branches. Its jumps at offset 42
independently select the same two destructors.

| Inferred role | File task | DNS candidate | Bytes each or file / DNS |
| --- | --- | --- | ---: |
| Drop Tokio Stage | 0x5a4bb50 | 0x2e8eff0 | 47 |
| Drop Tokio CoreStage | 0x5a4bf80 | 0x2e8f020 | 47 |
| Drop task result | 0x5a45d00 | 0x2e8ef20 | 195 / 194 |
| Drop standard I/O error | | 0x2e8f350 | 206 |

The wrappers test a 32-bit tag at offset zero. Tag 1 advances the
pointer by eight and tail calls the result destructor. Tag 0 tests the
word at +8 for a niche and zero before freeing the buffer at +16.
Other tags return. This fits the Running, Finished and Consumed cases
in [Tokio core.rs](../../../src/net-utils/vendor/tokio-1.53.1/src/runtime/task/core.rs).
Both compiled closures capture a String. Different application types
can produce these layouts.

The complete FDE reference stream gives 15 direct sites into the two
wrapper pairs and their two result drops. No RELATIVE pointer names
any of those six starts. The file Stage callers are 0x5a90520 and
0x5a99860. They each also call 0x5a45d00. The cell drop at 0x5a4daa0
calls both 0x5a4bf80 and 0x5a45d00. The consensus caller at 0x5a79730
references the raw task table at 0x64ba480. Slot 3 points to
0x5a90520. Slot 0 points to 0x5a96140 which calls 0x5a99860, the
reader 0x50dc740, the cell drop and the poll cleanup 0x5a44190.
The reader call follows the base/src/fu.rs 195:32 Location load.

On the other branch 0x2e91590 calls both 0x2e8eff0 and 0x2e8ef20.
The cell drop at 0x2e8f050 calls both 0x2e8f020 and 0x2e8ef20.
The latter tail calls 0x2e8f350 on its I/O error path. This agrees
with the [DNS cell evidence](../RE-002-node115-tokio-dns-response-drops-link/).
The other fixed-byte match at 0x2e8d5f0 instead calls 0x2e8d830.
77 FDEs match the fixed bytes of the I/O error helper. No credit
propagates to another interval.

## Implementation and comparison

[probe.rs](probe.rs) instantiates Tokio 1.53.1 blocking tasks for
the existing generic file reader over a vector of 20-byte elements
and for the standard String address iterator. The latter is only
compiled. The reference graph and data support those type hypotheses
without establishing the original application source names.

Two clean builds reproduce seven complete compiler sections covering
783 bytes. 707 bytes agree raw and all 695 fixed bytes agree. The
only masks are the 22 four-byte object relocations with addend -4.
Each field is checked against its expected target address. GOTPCREL
references to _rjem_sdallocx use 0x64df4a0, relocated to 0x635de30.
PLT32 references name the result drops, I/O error drop or
_Unwind_Resume at 0x63f0a50. These checks use target observations,
not independent link predictions. The FDE lengths and fixed unwind
instructions match. The three exception tables agree byte for byte
over the compiler-emitted extents. CIE linkage and linker placement
remain open. [Raw records](records.json) retain compiler and target
bytes, FDEs, exception data, symbols, fields, all seven same-length
search results and caller sites. [Offline replay](offline.log) gives
the split by address.

The file wrappers in unit 3 name the exact matching result symbol
in that unit. Among 175 FDEs of length 195, only 0x5a45d00 matches
the fixed bytes. The unit 2 copy differs in 47 fixed bytes. A 21-byte
element still matches both wrappers but changes result offsets
116, 117, 118 and 122. For DNS the unit 0 wrappers name a 350-byte
specialization. The matching 194-byte specialization in unit 1 has
the same Rust symbol before the ThinLTO suffix and points to the
matching I/O error drop. Its own wrappers are 42 bytes. Keep the
DNS comparisons separate, with no claim of a single linked chain.
The replay rejects a swapped output destination for each wrapper,
length changes and one low-bit flip at every target byte.

## Async tasks with a unit result

[future.rs](future.rs) uses a Tokio task that owns a vector of strings
and yields while draining it. Its output is (). The Stage destructor
tests the tag at +0. Tag zero dispatches to future cleanup at +8.
Tag one tests the task outcome and drops a boxed failure if present.
The two Stage copies agree. The CoreStage copy has the same length
but a different branch order and relocation offsets.

An exhaustive fixed-byte search finds 53 Stage and 32 CoreStage
candidates. The 15 Stage members assigned to node-runtime by
[wave 8](../RE-012-i3927-node-runtime-first-party-logic-wave8/)
have 52 incoming direct calls from vendored-crates FDEs. Each has
one distinct caller identified as set_stage. Its direct call at
+0x7d independently supplies the expected running-future drop.
Each matches the wrapper's tail jump field at +112. All 210
cross-substitutions fail. For example, 0x2b30920 calls 0x2a9bad0
and 0x2aa3380. The latter tail jumps to 0x2a9bad0. By contrast,
0x5a98ea0 and 0x5a42d10 agree on 0x5a5c2e0, already in consensus.
Four CoreStage candidates share one of the fifteen child addresses.
Keep them outside this correction.

These 15 previously compared wrappers account for 2,535 bytes,
2,317 raw and all 2,295 fixed. Fields at +92 and +157 are allocator
GOT references. The other PLT32 field at +165 is _Unwind_Resume.
The replay checks each FDE, exception table, operand, length and
single-byte low-bit flip. The probe demonstrates the generic
destructor shape only. Its one future cannot stand in for the
fifteen running futures. One child has a raw comparison, six have
relocation-qualified comparisons and eight remain untested in the
pinned catalogue. The workers section of records.json lists every
caller, setter, child, extent and comparison ID for these 15.
No new byte credit is inferred from repeated shape.

## Inventory and limitations

Use the linked member list at the digest in records.json, excluding
the 17 Stage addresses in inventory.exclude. These are compiler-generated
drop functions for dependency types. The CoreStage pair already has rust-core
allocation. The registry at 673fc4ffc779b35b9c3ddec71181ca2d8bc42adb
still counts the Stage pair under node-runtime and lacks 0x5a45d00.
The [replay](replay.py) verifies this distinction and recomputes each
component split. This is a bounded correction to the heartbeat packet
snapshot, not a refresh of unrelated registry changes.

Proposed node-runtime review set **745** intervals, down from 762
by 2,629 bytes. 167 raw, 548 relocation-qualified, one placed, three
extent mismatches and 26 open. Across the eight review sets this
leaves 10,040 distinct intervals. The file result comparison adds
one supplemental dependency interval. The other 21 already had
comparisons. No registry, total_function_windows or acceptance change.
Full component ownership, indirect dispatch, dynamically selected
error objects and the complete task poll remain open. Next resolve
the 0x5a96140 poll's caller-location argument and exception cleanup.

## Reproduce

Run from repo root with Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33, rustc and cargo 1.95.0 and the locked dependencies
cached. The compile-only harness uses the foundation-blocking and
file-mod-time-tracker locks, ThinLTO, overflow checks and two build
jobs. The cold callsite threshold of 60 and unit counts are probe
settings. No claim about original flags follows. The reference scan
writes an ignored cache. Use two fresh output directories.

```sh
p=research/work-items/RE-001-node115-task-stage-owners
python3 -B research/work-items/RE-001-node115-eight-way-closure/scan.py
for out in work/stage-a work/stage-b; do
    bash "$p/build.sh" "$out"
    python3 -B "$p/replay.py" "$out" >"$out/run.log"
    diff -u "$p/offline.log" "$out/run.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
