# RE-009 #3910 · Archive point task output delivery

Storage, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe source at bd029bdcdf. ELF virtual addresses. Static analysis only.

## Observation

Slot +24 of the [point task table](../RE-009-node115-archive-task-ownership/)
at 0x6449510 is a RELATIVE to 0x2b16f30. FDE 0x117e0f4 ends at
0x2b170a7. In both rebuilt images the only seven-pointer task table
with trailer, scheduler and ID offsets 1056, 32 and 48 selects a 375-byte
Tokio raw::try_read_output at this slot. Range table 0x64494c0 selects
a distinct 226-byte routine at 0x2b16880.

The point routine calls the readiness check at 0x2b16f4b. After taking
the stage it checks tag 1 at 0x2b16f73. At 0x2b16f9a the previous
output tag 4 skips release. Tag 3 takes the join error path. Otherwise
0x2b16ff1 calls the archive Result destructor. The copy at 0x2b17006
moves 0x3e0 bytes. Unwind cleanup at 0x2b17094 calls the point Stage
destructor. Tag interpretations depend on this layer's layout.

## Rebuild and placement

The locked [point task probe](../RE-009-i3910-point-task/) previously
produced 447 bytes and a 311-byte Stage. With LLVM inline threshold
215 on the binary crate it calls the Result drop out of line. Both
new builds reproduce the 375-byte output and 236-byte Stage extents.
This setting does not reproduce every task function in one image.

[offline.log](offline.log) records raw object comparisons. The point
output has 315/375 equal before placement and 315/315 outside 15
four-byte fields. The checker uses the post-ThinLTO symbol, relocation
type and addend together as a key before normalizing symbol hashes.
It places the fields with S + A − P. [census.json](census.json) records
the zero-field compiler bytes and each binding. [bodies.bin](bodies.bin)
is the placed output, 375/375 with zero masks.

* The range output reproduces 190/190 outside fields. It supplies the
  readiness check, panic message and Location, panic formatting, cleanup
  panic and unwind references. The latter also matches the ELF PLT.
* The point Stage at 0x2ab3c40 reproduces 212/212 outside fields.
  Its +0x63 allocator reference and +0xb3 Result tail jump supply three
  fields. Its registered address supplies the Stage call. The four
  memcpy fields use the single GLOB_DAT slot. No point output target
  displacement is used to choose its own binding.
* The existing object comparator checks FDEs outside the CIE, initial
  PC and LSDA references, and all exception bytes for the three routines
  (56, 44 and 16 bytes). It rejects truncation, shifted code, a shifted
  exception table and an opcode mutation. Each placed field is changed by
  one and one bit is flipped at every byte position as negative controls.

## Limits

The 34-byte panic message agrees. The compiler Location points to
Tokio 1.52.3 core.rs at 422:22 and the target to 427:22. This reproduces
the [version discrepancy](../RE-009-i3910-a-point-versions/). The
pointer placement does not establish data equality. The common Result
symbol at 0x2a978d0 has a 792-byte target FDE against 58 compiler bytes.
Its inlined row cleanup is a next question. The Stage and range helpers
are registered elsewhere and get no repeat credit. Only one Tokio
dependency window is proposed. No whole task, vtable, linker or storage
identity claim and no gate change.

## Reproduce

From the root on x86-64 Linux, Python 3.12 with pyelftools, rustc 1.95.0,
Cargo offline and locked. Use fresh output directories. The first loop
stages the same scratch crate inputs as the poll comparison. Both probes
use the earlier link-only RocksDB and Snappy placeholders. Native calls
remain unresolved and no binary is executed.

~~~sh
d=research/work-items/RE-009-i3910-point-output
(cd "$d" && sha256sum -c MANIFEST.sha256)
for i in a b; do bash research/work-items/RE-009-i3910-point-task/build.sh "$i"; done
bash "$d/build.sh"
for i in a b; do
  python3 -B "$d/census.py" "$i" >"work/point-output-$i.log"
  cmp "work/point-output-$i.log" "$d/offline.log"
done
~~~
