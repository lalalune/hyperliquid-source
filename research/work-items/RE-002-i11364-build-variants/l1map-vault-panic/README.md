# RE-002 #11364 · Which handler cleanup applies to Vault unwrap?

Foundation across core and std. Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c13ae706eb39a4131c7e8487fdd8d338c0bb6e3f. Static observations
and a conditional path inference. No runtime execution.

## Reproduce

Repository root with Python 3.12.3, Capstone 5.0.7 and rustc 1.95.0.
One locked offline ThinLTO release build with saved objects and v0
symbols, repeated comparisons. Reuse sibling objects or run line two.

~~~sh
p=research/work-items/RE-002-i11364-build-variants
bash "$p/l1map-visitor-frames/build.sh"
b=$p/l1map-vault-panic
python3 -B "$b/panic.py" >work/i11364/panic.replay
cmp "$b/panic.log" work/i11364/panic.replay
(cd "$b" && sha256sum -c MANIFEST.sha256)
~~~

## Evidence and comparison

- Change types: non-ui
- Proof of change: Previously isolated matches now connect two drop calls to six successive bodies and both payload tables. Nine table entries bind to compiled definitions. All 15 header lookups, function ranges, CIE/FDE comparisons and three LSDAs agree.
- Runtime logs: [Offline comparison](panic.log) gives each ELF start VA and length, raw target and compiler bytes, recorded symbol, section, offset and field list. Field rows resolve PC32, PLT32 and GOTPCREL operands. Table rows show both 56-byte records before relocation and slot rows resolve absolute entries.
- Test results: Repeated replay agrees. Reject short bodies, 749 single-bit changes outside the 30 four-byte operands in 869 bytes, shifted message data and a landing offset changed from 122 to 123. The even tag control selects the other call.

Calls at 0x247c437 and 0x524ffb7 share unwrap_failed at 0x1680c10.
Its message matches 43 bytes at 0x46e992. At 0x1680e60 LEA produces
2*43+1 in RSI. At 0x1680e80 panic_fmt stores this word alongside
the string pointer and passes their address inside the panic record.
0x5c826c0 copies the pair of pointers. The 9-byte backtrace shim at
0x5c78380 forwards RDI. None of these five frames has a local LSDA.

At 0x5c812d0 the handler dereferences the first pointer and tests
the low bit of the second word. Consequently this message takes the
branch at 0x5c812e2 to 0x5c8131a, shifts the length back and selects
StaticStrPayload at 0x64c3188. Its hook call at 0x5c81344 has no local
pad. The other branch uses FormatStringPayload at 0x64c31c0.
Only its hook call at 0x5c81312 lies in [55,72) relative to the handler.
Landing at 0x5c8134a preserves the exception in RBX, skips deallocation
for a signed nonpositive size, otherwise calls through 0x64df4a0,
then resumes through 0x63f0a50. Both hook calls resolve to 0x5c9b316.

## Limits

Bulk unwind rows already exist for the handler and payload cleanup
methods. No additional text registration or gate. Names follow the
compiled objects and may have aliases. Small bodies alone have weak
discriminating power. Position-dependent unwind fields compare by
referent. Method-internal field destinations are logged without recursive
closure. Hook behavior and whole-section identity remain open.
Next compare the hook's own LSDA and dispatch at 0x5c9b316.
