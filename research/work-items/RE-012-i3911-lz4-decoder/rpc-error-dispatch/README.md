# RE-012 #3911 RPC short length error dispatch

Transport on Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base 835bae841ae4ed714567224d66bbcc65e9fffc83.

## Reproduce

Use the [placement prerequisites](../../RE-012-i3911-b-lz4-dictionary/compressor-placement/README.md)
including work/lzproof/0.11.6.crate, pyelftools 0.32, the Cargo.lock.in
registry cache and a fresh errprobe and second directory name. From root,
obtain the pinned MIT/Apache-2.0 anyhow archive if absent. All analysis is
offline. Only the build tools run, neither node nor probe executes.

```sh
q=research/work-items/RE-012-i3911-lz4-decoder/rpc-error-dispatch
curl -fsSL https://static.crates.io/crates/anyhow/anyhow-1.0.86.crate -o work/lzproof/anyhow.crate
bash "$q/build.sh"
PYTHONPATH=work/lzproof/py python3 -B "$q/check.py" >work/lzproof/dis.log
cmp "$q/offline.log" work/lzproof/dis.log
```

## Evidence

Change types: non-ui

Test results: [Offline log](offline.log) records two separate locked
Rust 1.95.0 ThinLTO builds of prefix.rs, their linked operands and the
target bytes. See build.sh for archive hashes and options. The probe
isolates the size reader's question mark conversion from the
[parent decoder](../README.md). Its Cargo inputs are local comparison
inputs only. No inference about the original Cargo graph.

Proof of change: In ELF VAs the decoder unsigned length <= 3 edge at
0x477f8dd reaches 0x477ffba and stores tag 2. The call at 0x477ffcb
enters From at 0x4775f10, then 0x4775f2e calls construct at 0x4775d40.
The constructor stores table 0x6496b38 at offset zero before the
48-byte backtrace field and 24-byte payload. Match each slot in order
against compiled symbols via RELATIVE entries. The concrete error is
inferred as lz4_flex::block::DecompressError. object_ref returns +56
and 0x6496738 while object_boxed preserves the base and returns 0x6496918.

Runtime logs: offline.log. The two separate drop entries at 0x477a940
and 0x477aa80 both call the constructor cleanup helper 0x47795c0 only
for tag 2 at +8, then release 80 bytes via 0x64df4a0 on normal and
unwind paths. The front-only drop after downcast has identical behavior
here. Swapping the drop targets fails the relocation check.

## Comparison and limits

All seven extents use actual FDE lengths. Raw equality rises from
313 to 379 of 379 bytes after applying the listed source relocation
fields, without masking. Each placed byte is mutation tested. Placement
is conditional on observed layout including the downcast constant
address and the two trait tables. The six 24-byte RELATIVE records
agree given the listed function placements and the table has 48 zero
bytes on disk. No independent linker prediction. The 16-byte TypeId
differs in both builds, so downcast data identity remains open.
Allocator and lazy cleanup internals remain outside this comparison.

Controller recommendation: refine existing duplicate and twin records
at 0x47759f0, 0x4775b10, 0x477a940 and 0x477aa80 with these role bindings.
No new code denominator or gate. Next compare both trait tables and
their Display upcasts.
