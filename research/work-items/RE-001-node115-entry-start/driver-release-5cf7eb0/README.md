# RE-001 #3929 · Which allocations does the displaced driver release?

Node-runtime to foundation, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0bf93c38f77253f10ce91df317473fdb415ef9cd.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, Capstone 5.0.7, GNU readelf 2.42 and rustc 1.95.0 LLVM 22.1.2.

```sh
p=research/work-items/RE-001-node115-entry-start/driver-release-5cf7eb0
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > /tmp/driver115.log && diff -u "$p/offline.txt" /tmp/driver115.log
```

Static only. Replay checks the complete [displaced caller](../displaced-core-5cf8810/README.md)
log and uses its digest-checked ELF reader. offline.txt includes actual
readelf -wf ranges, -rW slots, catalogue identities and complete VA disassembly.

## Evidence

The prior packet stopped at the driver. The normal jump at 0x5cf884f and
cleanup call at 0x5cf8877 share [0x5cf7eb0,0x5cf7f62). NEG overflows only
for word +8 equal to 2^63. That path decrements the count through +16,
tail-transferring on zero via 0x64e17f8 to 0x5ce9190 (40-byte allocation).
Otherwise NEG leaves carry clear only for zero, which skips releasing
12 times the word through slot 0x64df4a0. Both ordinary cases close the
dwords at +32 and +48 through R14 from 0x64dfe78 and decrement through
+40. Zero selects 0x64e1800 to 0x5ce8560 (16 bytes).

The LSDA at 0x404a78 covers that six-byte call with landing 0x5cf7f4b.
The landing passes +56 to 0x5ce9860 before resuming. Normal flow inlines
the corresponding weak release. The 16-byte helpers have identical Rust
object code but distinct incoming edges. Each of the three helpers skips
the all-ones pointer, decrements the second word atomically and transfers
only on zero through 0x64df4a0 to 0x635de30.

## Comparison and limits

Independent counts.rs, no Cargo dependencies. Two identical rustc
--edition=2021 --crate-name=counts --crate-type=lib -O -C relocation-model=pie
--emit=obj builds. Each full helper matches 27/30 raw and 30/30 after one
GOTPCREL, no masks. Swapping sizes changes offset 17. Sentinel, count
offset and relocation corruptions fail. Acquire fence and Release ordering
are model choices indistinguishable here. An exploratory independent driver
model produced 199 versus 178 bytes with different branch ordering and
inlined unwind cleanup. No new driver build match claimed.

Existing catalogue coverage includes all four bodies and the prior core
and restore windows. Request linkage annotation only, no duplicate credit,
version attribution, integrated build, runtime result or gate. Next trace
the sibling deque's task release and panic metadata across unwind edges.
