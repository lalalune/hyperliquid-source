# RE-001 #3929 · Block sampler map keys at 0x5b926e0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base af2f3f58c4. ABCI research allocation, rust-alloc dependency.
Can alloc's Vec collector account for the discarded pointer vector in
[the block step sampler](../RE-008-block-step-sampler-report-115/README.md)?

## Evidence

The empty-attribution S3 row and the decoded ELF .text FDE both span
0x5b926e0..0x5b92992. In sampler 0x5b2a130 the direct calls at
0x5b2a51a and 0x5b2a662 each precede a conditional free at +26 through
0x64df4a0. Capacity scales by eight. Inside the collector tag 2 walks
two spans with 32-byte rows, advancing by 0x20 at 0x5b92728. The other
path calls 0x51360a0 at 0x5b9273c and 0x5b928a3. At 0x5136261 the
iterator computes the key address in RAX as node + 0x110 + 4i and
the value address in RDX as node + 8 + 24i. The collector keeps RAX.
An empty input returns (0, 8, 0) at 0x5b92937. Growth at 0x5b928fd
calls 0x5963a10 with size and alignment 8.

## Implementation and comparison

[i17keys.rs](i17keys.rs) uses the repository L1Map with u32 and String
as layout representatives. The inferred projection collects references to
four-byte keys. The value type, key signedness and original wrappers are
unknown. A single discard wrapper yielded a 695-byte function with an
extra return-pointer move and different registers. Two users of the same
projection give a local SpecFromIterNested::from_iter symbol with the
observed return convention. The length consumer is a code generation
probe only. Neither target call site needs the length.

The single registered FDE matches **663/690 raw, 658/658 outside eight
four-byte PLT32 or GOTPCREL operands**. [records.json](records.json)
retains offsets, differences, symbols, computed destinations and the
matching 24-byte LSDA at 0x3f9bac. The checker resolves the three GOT
slots and resume import. Changing the opcode, shortening the extent,
flipping any of the eight displacements or changing the exception table
fails. [offline.log](offline.log) records the results.

The local tree iterator is only 502 of the required 534 bytes. Its layout
agrees. For an independent check the replay compares all 534 bytes against
[the existing sysroot build](../RE-002-node115-sysroot-imports-link/linked-code.bin)
at offset 1037733 except two PC32 fields. The fields at +507 and +522
lead to 0x64a3718 and 0x64a2068. Both RELATIVE addends point to the
pinned rustc btree/navigate.rs path, with line/column 534/47 and 161/36.
The 142-byte reserve body matches the [placed build](../RE-002-node115-sort-reverse-link/linked-code.bin)
at offset 252537. Neither helper earns credit. The same source also
passes at 0x5b70cf0 with its own LSDA at 0x3f79d8 and identical destinations.
That S3 row already has an attribution and is excluded. No vtable edge is
observed in the collector. Full CFI, allocator and unwind implementations,
caller reconstruction and integrated ELF placement remain open. No gate change.

## Reproduce

From the repository root on Linux AMD64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12, Capstone and pyelftools. The genesis lock supplies
tikv-jemallocator. [build.sh](build.sh) uses ThinLTO, two codegen units,
checked overflow and LLVM inline threshold 100. These probe settings
are inferred. No target or probe execution.

```sh
set -eu
p=research/work-items/RE-001-node115-sampler-map-keys
(cd "$p" && sha256sum -c MANIFEST.sha256)
for out in work/sampler-a work/sampler-b; do
    python3 -B "$p/replay.py" --check "$out" >"$out.log"
    diff -u "$p/offline.log" "$out.log"
done
objdump -d -Mintel --start-address=0x5b926e0 --stop-address=0x5b92992 artifacts/node/115/hl-node
```

The initial capture used --record and --register before make catalogue.
Next trace the sampler's insertion path to identify the 24-byte value.
