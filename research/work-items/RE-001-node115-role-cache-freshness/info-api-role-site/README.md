# RE-012 #3921 Info API role lock registration site and probe

Linux x86-64 node #115 only, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d5280f40cffb06f1dfb69d2542502616f84f059c, component info-api.

## Reproduce

From the root with Python 3.12, Capstone 5, binutils 2.42 and rustc
1.95.0. Only independent Rust probes execute. No Cargo dependencies.

```sh
make fde-index
d=research/work-items/RE-001-node115-role-cache-freshness/info-api-role-site
bash "$d/check.sh" | cmp - "$d/offline.log"
```

## Evidence

The preceding profile packet left the context opaque. offline.log
records ELF VAs, FDE ranges, disassembly slices with bytes, RELATIVE
addends, compiler data, static expectations and both Rust runs.
At 0x2aed84b and 0x2cb8e6b the fifth argument identifies two different
records for the same site. The 28-byte label travels separately. The
wrapper saves r8 in r14 across the nonempty label copies, restores it,
then forwards it in rdx to 0x154c700 through slot 0x64e1078.
The unwind call at 0x2505b09 passes the same stack offset to
0x15516f0 via 0x64e1088.

The constructor copies 16+4 bytes of the location and takes the old
value of lock xadd at 0x64ffe58 in BSS. It places this at key +24
and clears byte +32 of the returned 40-byte context. The 56-byte
table entry compares serial, line, length and file contents. Column
is absent. The label is a separate value. Source type and original
atomic ordering remain inferred. SeqCst is a modeling choice.

## Implementation and comparison

site.rs independently models the key and specializes the table probe
to the 42-byte path. Static projection uses constants decoded from
each arithmetic sequence and the observed one paired iteration,
then overlapping final 16 bytes. Both projections agree with debug
and optimized Rust on six old IDs including wrap. A column-for-line
mutation disagrees six times. No specific runtime counter assumed.

Controller data candidates are two 24-byte records at 0x6446328 and
0x644c9d0 and 42 bytes at 0x432b83. No coverage at their starts in
base data-coverage.json. Each Rust object matches the unrelocated
record and filename raw without masks. Its R_X86_64_64 at offset zero
names the matching file section with zero addend. Both target RELATIVE
addends point to that file. One source record reused twice, 90 target
bytes. Single-bit changes at each source byte fail equality.

## Limitations

No text identity, general path hashing, synchronization, allocation,
vtable, runtime or gate claim. Static equations reflect manual instruction
analysis. Next resolve how dropping this key changes both global tables.
