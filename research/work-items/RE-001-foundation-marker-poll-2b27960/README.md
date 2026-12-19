# RE-001 #3906 · Poll and completion of the file marker task

Foundation allocation on Linux x86-64 node #115,
artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static comparison of Tokio 1.53.1 dependency functions. Base def114e978
plus the shell poll verifier. No executable was run.

## Question and observations

How does the blocking caller at base/src/fu.rs:252:32 return the
file helper's error, and can it be distinguished from the one at
256:23? The [first Location](../RE-001-node115-loc-edge-2b27b31/README.md)
and [second Location](../RE-001-node115-loc-edge-2b2b5c1/README.md)
are at 0x64470e0 and 0x63fc108. Both calls load RDX with that pointer
and pass a pointer and length from the 24-byte capture in RDI and RSI.
Their shared slot 0x64e09e0 resolves to 0x1505a50, the
[marker helper](../RE-009-node115-restore-publication-staging/README.md).

| Range, exclusive end | FDE | LSDA / bytes | Raw equal | Outside fields | Fields |
|---|---|---|---:|---:|---:|
| 0x2b27960..0x2b27e78 | 0x117fdf8 | 0x263990 / 148 | 1071/1304 | 1066/1066 | 58 |
| 0x2b36dd0..0x2b37156 | 0x11822c0 | 0x2652b8 / 96 | 755/902 | 755/755 | 36 |

0x6449740 points to the first poll. Table 0x6047e4 dispatches to
+0x77, +0xf4, +0xbc and +0xcb. At +0x1db the poll calls the helper,
saves RAX on the stack and releases the owned buffer. At +0x29d
the saved word returns to RAX and then goes to the task output.
The tail jump at +0x345 reaches 0x2b36dd0. The object has the
same poll-to-completion edge. Both use the same Stage and Cell
drop symbols at the same respective destinations.

## Controls and limits

0x644a140 points to the second poll at 0x2b2b3f0. Here a nonzero
return goes through the first slot of the pointed-to table at
+0x1ec. The code clears the output word. This supports immediate
error disposal. The candidate using drop followed by Ok(()) has the
right 1,262-byte size but reverses the two XOR instructions at
+0x2a0. The verifier requires those exact differences at +0x2a1 and
+0x2a3. No qualification is claimed. Its completion at 0x2b39820
qualifies against the same compiled function used for 0x2b36dd0.
Stage and Cell destinations differ. We retain it as a control and
register only one representative of that compiled body.

For 0x2b27960 replacing the private explicit string destructor with
ordinary field destruction preserves length but moves two loads
ahead of the sentinel check. Only 1,038 of 1,066 non-field bytes
then agree. A redirected completion or Stage field also fails the
destination checks despite passing the field-only comparison.
Truncation, extension and every individual low-bit mutation fail.
The two builds agree on the full positive bodies, call bindings,
switch offsets and exception tables. The verifier checks GOTTPOFF
load/add relaxation to immediate move/LEA at -0x1130 and the
TPOFF32 pair at -0x460 and -0x458. CIE and FDE pointer fields
are resolved separately as in the shell poll verifier.

The worker models the borrowed string and caller Location ABI only.
The probe Locations worker.rs:24:13 and 28:20 differ from the target.
The four poll diagnostic strings and Tokio Location suffixes and
coordinates match. Cell, cancellation and guard bodies agree outside
relocations for both paths. Stage compiles to 209 bytes against
208 at 0x2aade80 and 186 at 0x2aad5d0. No helper credit is added.
The second poll, concrete worker, erased waker, recursive helper
bindings, full linked data and ELF identity remain open.

## Reproduction

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, Capstone
5.0.7 and binutils 2.42. The shell spawn scripts supply the locked
offline inputs. The two libraries compile at opt-level 3 with
overflow checks, one codegen unit each, followed by a ThinLTO driver.
Only object files are read. Use fresh paths from the repository root.

```sh
s=research/work-items/RE-001-foundation-shell-spawn-2b3c9d0
p=research/work-items/RE-001-foundation-marker-poll-2b27960
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in "$PWD"/work/marker-{A,B}; do
    bash "$s/build.sh" "$d"
    bash "$s/result.sh" "$d"
    bash "$p/build.sh" "$d"
done
bash "$p/build.sh" "$PWD/work/marker-B" --implicit
python3 "$p/replay_marker.py" work/marker-{A,B}/markers --implicit work/marker-B/markers-implicit >work/marker.log
cmp "$p/offline.log" work/marker.log
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b27960 --stop-address=0x2b27e78 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2b2b3f0 --stop-address=0x2b2b8de artifacts/node/115/hl-node
```

Use --write on replay_marker.py to regenerate census.json and
bodies.bin. offline.log includes both controls and all field bindings.
