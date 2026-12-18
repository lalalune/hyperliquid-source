# RE-001 #3906 | What gets released when two named launch futures are dropped?

Component `foundation`, Linux x86-64 node #115, `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `a9c19473ef9576689483f4613553c7abb11752a4`. Static analysis only.
This follows the launch sites in [wave 1](../RE-001-node115-foundation-spawn-wrapper/)
and [wave 2](../RE-001-node115-foundation-spawn-wrapper-w2/). Both drop functions
were absent from the registry. The allocation follows those callers. Both new
windows carry the dependency tag `rust-core` for compiler-generated drop glue.

## Observations

All addresses are ELF VAs. The verifier decodes the two wrapper FDEs, checks
their name and vtable xrefs and follows R_X86_64_RELATIVE records at the
drop and poll slots. Direct cleanup calls reach the same starts.

| Launch | Vtable, size/align | Direct cleanup call | Drop FDE range, end exclusive | Poll |
|---|---|---|---|---|
| 0x5a79380 override fraction updater | 0x64b8e18, 224/8 | 0x5a79487 | 0x5a3c960..0x5a3ca86 | 0x5a794a0 |
| 0x5a7b160 consensus out_recver | 0x64b8eb0, 552/8 | 0x5a7b29f | 0x5a5cd10..0x5a5cdbc | 0x5a7b2c0 |

- The updater tests byte +0xd9. States 0 and 3 release the counter at +0xd0
  (last reference through 0x64e7250) then transfer to 0x5a50500 at +0xa8.
  State 3 first tests +0xa0 and +0x98. Only when both equal 3 does it
  decrement the counter reached through +0x30, selecting the last-reference
  slot by +0x28 (zero 0x64dfdb8, nonzero 0x64dfdc8), then call 0x5a52490
  on +0x38. Other outer states return without those releases.
- The receiver tests +0x220. Both 0 and 3 release +0 via 0x5a572a0,
  +0xa8 via 0x5a4e800, then +0x50 via 0x5a3aaf0. Other states return.
  Cleanup pads continue with the remaining fields after an unwinding call.
  Both bodies use 0x63f0a50 (_Unwind_Resume PLT) and slot 0x64df4c0
  (0x1680cab, panic_in_cleanup).
- [offline.log](offline.log) records the exact instruction-field destinations,
  GOT addends, FDE addresses, call frame instructions and LSDA bytes.
  The latter two match the object in each case. The comparison excludes
  FDE placement fields and CIE/personality identity.

## Reproduction

From the repository root on Linux x86-64 with rustc 1.95.0, pyelftools 0.33
and Capstone 5.0.7, run the following. The Rust probe uses only the pinned
sysroot, emits unlinked objects under work/ and executes no target code.

```sh
d=research/work-items/RE-001-node115-foundation-launch-drops
python3 "$d/replay.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x5a3c960 --stop-address=0x5a3ca86 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a5cd10 --stop-address=0x5a5cdbc artifacts/node/115/hl-node
```

To regenerate from the reference tree use `python3 "$d/replay.py" --register`
then `make catalogue`. The script uses the repository's shard-aware upsert
with fp-foundation.json and rejects overlap with other windows.

| Start | Raw equal | Object relocation fields | Equal outside fields |
|---|---:|---:|---:|
| 0x5a3c960 | 252/294 | 14 | 238/238 |
| 0x5a5cd10 | 130/172 | 11 | 128/128 |

Two deterministic builds of [launch.rs](launch.rs) give two relocation-qualified
matches, zero raw-equal bodies and zero unmatched among these two selected FDEs.
[bodies.bin](bodies.bin) contains the unmodified compiler sections.
[windows.json](windows.json) lists each four-byte PLT32 or GOTPCREL field
(addend -4) and its symbol binding. The comparator also checks the target
displacement against that binding. It rejects a low-bit flip at every byte,
including the masked fields, truncation and one trailing INT3 per function.
A scratch receiver with a single seven-word saved array placed Links at
+0x20. Splitting this into a six-word await and one saved word recovered +0x50.
A scratch updater using Arc of small integers merged the slow paths and
produced 184 bytes. Separate external finalizers preserve the observed dispatch.

## Inferences and limits

The updater is consistent with two nested waits and a two-variant timer handle.
The receiver is consistent with a trivial-drop wait. The captures, nested
future types and reference-count ordering are layout or implementation
hypotheses. The probe models the observed decrement and leaves finalizers
opaque. No callee bodies, poll logic, complete vtables, linked layout or
runtime behavior are credited. Foundation identity remains open.
Next resolve the receiver's two opaque drops at 0x5a572a0 and 0x5a4e800
against their other callers and their field ownership.
