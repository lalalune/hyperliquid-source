# RE-001 #3929 · Which task does current-thread spawn release?

Node-runtime / foundation, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b8fd3a82876a1dc8f8f64475f5f22c6c4a95f0bc.

## Reproduce

From the repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33, GNU readelf 2.42 and rustc 1.95.0 on Linux x86-64:

```sh
d=research/work-items/RE-001-node115-entry-start/spawn-release-15e6260
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >/tmp/spawn115.log && diff -u "$d/offline.txt" /tmp/spawn115.log
```

Replays the [independent Rust drop](../deque-task-5ce1980/README.md)
including its exact two-build flags, sysroot dependencies, relocation
checks and synthetic count tests. No captured execution. offline.txt
preserves six full readelf FDEs with catalogue hashes and VA disassembly.

## Observation and interpretation

Previously the deque comparison left the dynamic destination open.
For this producer, 0x15e629a passes initial state 0xcc to 0x15fc4a0.
The latter stores table 0x64025a0 at stack+16 and copies it via xmm1
to allocation+16. The table's +56/+64/+72 words agree with intrusive
links, scheduler and ID at cell offsets 80/32/40. Both inputs to
0x16005e0 alias the returned cell.

* Closed list calls table+48 then subtracts 64. If the previous high
  count is one, 0x160074a calls table+16, relocated to 0x15e4ea0.
  The normal and exceptional frees use size 128 and flags 7, agreeing
  with creation. Closed returns zero, skipping scheduler submission.
* Successful insertion returns the original r14. If the optional hook
  throws, LSDA 0x184a14 selects 0x15e631b. A non-null notification
  goes through 0x150d9f0. If scheduler submission throws instead,
  0x15e6316 skips that drop. Inside submission the TLS registration
  call has its own landing at 0x5cf39f2 dropping the saved notification
  through the prior deque helper 0x5ce0ab0. Both helpers select the
  same deallocator only on last reference.

## Comparison and limits

The same independently compiled Task drop at 0x150d9f0 matches 53/64
raw and 64/64 after PC32 fields +42/+49 and GOTPCREL +60, zero masks.
The parent checks symbols, addends and assertion bytes. Source location
metadata differs. Three shifted references and incorrect slot, landing
and callback controls fail. Shared make verify failed on an unrelated
src/evm-rpc/src/handlers.rs digest and catalogue-check on missing evidence
pinning. No shared edits. Annotate existing windows only. No gate,
new byte credit, crate version, runtime reachability, whole ELF or
universal deque membership claim. Next resolve both +32 join fallbacks.
