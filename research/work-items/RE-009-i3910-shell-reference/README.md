# RE-009 #3910 | File publication and shell runner references

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison only. The captured node, the rebuilt probes, commands in the
probes and network lookups were never run. The source inputs and reference
rows were checked against `ff4f64cdc1ce52546e824625647824f2a264e3a4`.

## Result

The four `shell-files` rows of the [reference check](../RE-009-i3910-storage-reference-check/)
had 19 `other` operands. One linked Rust profile changes all 19 to `code`.
The other 95 classes, field offsets, kinds, deltas, target destinations and
four root templates stay unchanged. [records.json](records.json) is the
four-row export for `verify.check` under harness `shell-reference`.
[improvements.tsv](improvements.tsv) names the 13 distinct callees.

| Root | Bytes | Fields | Raw equal | Equal outside fields | Placed equal | Resolved |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `0x15024a0` write bytes | 561 | 19 | 487 | 485/485 | 561 | 6 |
| `0x15028f0` copy directory | 648 | 22 | 562 | 560/560 | 648 | 4 |
| `0x1505a50` touch | 281 | 8 | 249 | 249/249 | 281 | 3 |
| `0x1535fd0` wait inner | 1,614 | 65 | 1,371 | 1,354/1,354 | 1,614 | 6 |
| Total | 3,104 | 114 | 2,669 | 2,648/2,648 | 3,104 | 19 |

The classifier reports 62 code, 15 data, 33 symbol, one location and three
cell fields. Every reference meets its equality rule in the first three
windows (1,490 bytes). In the fourth, `+0x240`, `+0x4e2` and `+0x4fb` access
the `ARGUMENTS` static. An independent caller fixes its base at `0x64f01c0`
and state at base + 24. Its runtime contents remain unknown. All four
normalized unwind records agree in range, call frame program, CIE,
personality, exception table and referenced types.

## Source and controls

[generate.py](generate.py) stages the [shell and files harness](../RE-009-i3910-storage-dec24-shell-files/).
It uses the [generated name](../RE-001-node115-foundation-registration-retry/)
as a separate clock and generator, the [literal search callers](../RE-002-node115-str-contains-ranged/)
and the [filtered argument rendering](../RE-012-node115-startup-join-15b0450/).
The move projection builds a discard plan and invokes the borrowed runner.
The copy projection retains the consuming runner. Both render nonempty views,
testing the trimmed string while passing each original view to shlex 1.3.0.
The harness retains a `wc -l` render, I/O error cleanup and selected std
functions by address to recover sharing across code generation units.
All vendor sources are unmodified.

[prepare.sh](prepare.sh) uses the locked registration-retry graph, including
rand 0.8.5, vendored chrono 0.4.38 and the tikv-jemalloc-sys native archive.
The shell harness keeps its Rust allocator shim and links the real archive.
The `cc` build dependency uses shlex 2.0.1. The runtime renderer uses the
repository's shlex 1.3.0. The cargo log retains chrono's unexpected `bench`
configuration warning. Two fresh dependency builds and final links gave
identical compiler, helper and classifier exports. Whole ELF and native
archive hashes differed and are retained in [offline.log](offline.log).

Four separate links preserve all root templates and expose the ambiguity.
[negative.json](negative.json) stores changes from the selected records and
the hashes of the complete reconstructed control rows. [controls.py](controls.py)
rechecks all rows and rejects promoting each changed operand.

| Profile | Observation |
| --- | --- |
| `units16` | 16 base units yield the 428-byte inner Quoter at copy `+0x162`. The 20-unit profile yields the 469-byte outer join. |
| `inline-drop` | Removing both address uses of I/O error cleanup breaks 12 references, including the 221-byte metadata helpers and 394-byte move. |
| `collect` | Collecting split directly produces a 2,105-byte search at wait `+0x116` instead of 1,186. |
| `no-lookup` | Omitting the socket-address method pointer produces a 10,681-byte spawn at wait `+0x2c3` instead of 9,849. |

## Evidence and limits

[review.py](review.py) first exports compiler bytes, FDEs, diagnostics and
hashes of the destination-free compiler inputs from the saved post-ThinLTO
objects. It then calls the original `refs.windows` and `verify.check`.
The reference classifier decodes target operands. Its body output is discarded.
The standalone verifier rechecks the top-level results. Rebuilding reruns
the classifier's callee and pointer searches.

[place.py](place.py) receives the compiler inputs without `to` or `class`,
checks their hashes, erases the four bodies together with two different fill
bytes and excludes intersecting FDEs from the search. It uses exact masked
FDE candidates, ELF relocations, imports, the existing jemalloc entry map
and disjoint witnesses adapted from [publication](../RE-009-i3910-db-publish/)
and [shell placement](../RE-009-i3910-shell-place/). In particular, the
writer diagnostic and output routine select the two copies of String display.
Move establishes the short command group and shared error paths. Three
compiler literals distinguish the 115-byte closures among 16 matching shapes.
A separate process group and output caller select Child and Command cleanup.
The two internal root calls use the declared starts. The 41 other instruction
operands are in [witnesses.tsv](witnesses.tsv). Both passes derive all
114 [placements](placements.tsv) before comparing against the four original
bodies. Each writes a signed 32-bit `destination + delta − (field VA + 4)`.
The final comparison masks zero bytes. [comparison.json](comparison.json)
records raw differing offsets, FDE metadata and both hashes.

[helpers.json](helpers.json) retains the 13 referenced definitions from the
same objects. [helpers.tsv](helpers.tsv) reports 13,674/14,918 raw bytes
and 13,402/13,402 outside 379 four-byte fields. Eleven unwind records
agree fully. Only `0x1501360` and `0x15b0450` have four extra trailing
DW_CFA_nop bytes in the object. Two disjoint thread-local initialization
callers at `0x5bb9730` and `0x1562120` also predict the generator's three
THREAD_RNG_KEY fields from a common base of `-0x4a8` and addends 8, 0, 0.
The remaining nested relocations have no new independent placement claim.
The probes establish a compatible compilation context. The original build
profile, runtime side effects, static contents, whole-program layout and
transitive equivalence remain open. This supplements existing windows.
No registry, coverage or milestone change.

## Replay

From the repository root, Python 3.10 or later with the pinned node available.
The static replay verifies the 19 improvements, retains the three cells and
rejects byte, length, record, negative-profile and TLS changes.

```sh
p=research/work-items/RE-009-i3910-shell-reference
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For the compiler replay use Linux x86-64, rustc and cargo 1.95.0, cached
locked dependencies, a native C toolchain, file and binutils. Run in a
fresh scratch directory. The recorded run used `nice -n 18 taskset -c 14`
for each command and one build job. No dependency fetch is performed.

```sh
set -eu
p=research/work-items/RE-009-i3910-shell-reference
d=$(mktemp -d)
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=1 RUSTUP_TOOLCHAIN=1.95.0
for i in A B; do
    bash "$p/prepare.sh" "$d/deps-$i"
    bash "$p/build.sh" "$d/deps-$i" "$d/$i" selected
    python3 -B "$p/review.py" "$d/$i/objects" "$d/$i-results"
    for f in compiler.json helpers.json records.json; do cmp "$p/$f" "$d/$i-results/$f"; done
done
for mode in units16 inline-drop collect no-lookup; do
    b="$d/negative-$mode"
    bash "$p/build.sh" "$d/deps-B" "$b" "$mode"
    python3 -B "$p/review.py" "$b/objects" "$b-results"
done
python3 -B "$p/controls.py" "$d" "$d/negative.json"
cmp "$d/negative.json" "$p/negative.json"
python3 -B "$p/check.py"
```
