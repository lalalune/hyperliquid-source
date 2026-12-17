# RE-007 #3916 risk — compiled queue dispatch and four dependency bindings

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6cdf96033fc0885a09df4170bce92ac230d370c4. Change types: non-ui.

## Reproduce

From root, with fresh work directories, GNU binutils 2.42, patch and
Capstone 5.0.7. Rust and Python versions in results.txt. Static only.
No executable linked. The visitor declaration is an opaque call boundary.

```bash
set -eo pipefail
q=research/work-items/RE-007-node115-nested-key-iterator-source/dispatch-link
for n in 1 2; do
    bash "$q/replay.sh" work/linked$n | diff - "$q/results.txt"
done
bash "$q/../dispatch-drain/replay.sh" work/drained | diff - "$q/../dispatch-drain/results.txt"
bash "$q/../inline-walk/build.sh" work/walked | diff - "$q/../inline-walk/results.txt"
```

## Evidence

Proof of change: dispatch-drain compared logical Rust output. Here rustc
emits the dispatch body and four linked helper candidates together.
layout.patch specializes the source in scratch only. It gives State field
order, restores 104-byte values, captures owned keys, checks returned
indices with get and borrows callback rows. root.rs keeps heap entry
points addressable and isolates the visitor. No target bytes in compilation.

Runtime logs: results.txt includes eight JSON records (lines starting with
a double-quoted address key in braces). Each includes plain compiler hex,
target FDE digest, label, length and relocation tuples of field offset,
ELF type, symbol, destination. Source digest hashes Python sorted JSON
of the printed generated-source hash map. Raw bytes exclude no fields.
Placement computes destination minus field VA minus four for PLT32 (4)
and GOTPCREL (9, slot VA). No normalization masks.

| ELF VA | alloc dependency | raw equality | placed equality |
|---|---|---|---|
|0x4ecae60|heap pop|no|1060/1060|
|0x4ecb990|heap push|no|446/446|
|0x57f4ac0|address ring search|no|455/455|
|0x57f36b0|inner ring search|yes|283/283|

These reproduce prior dependency findings (RE-006 heap-bodies and
order-ring-miss, RE-001 foundation map lookup). New evidence binds the
actual four emitted symbols through the caller relocations, including
which search each call uses. No additional registration requested.

Test results: all 2244 single-position low-bit changes reject helper
identity. Four separate hypothetical placements at 0x5a164d0 + i*0x640
have 13 call fields each. All differ in extent (1652 vs 1594 bytes).
The larger bodies cannot coexist at that spacing. Each static comparison
uses a separate machine with the entire compiler body and all four
placed dependencies. Both sides use the target collector, visitor hook,
memcmp and grow contracts from dispatch-drain. The compiler's three
Rust dealloc edges use synthetic slot 0x7000000 checking alignment 8.
The target uses slot 0x64df4a0 checking zero flags. This remains an ABI
gap. Unwind binding is hypothetical and unexercised.

Two builds agree. Each placement reaches 315/367 decoded instruction
starts over 112 cases, including all four helpers. All 448 normal returns
agree on the recorded visits and restored heap. Changing the compiled
inner stride from 112 to 104 at +0x4ac diverges in all four. Earlier
dispatch-drain now accepts a per-candidate return offset, defaulting to
the original target offset. inline-walk needs dispatch.rs in its scratch
copy after the module export. Both replays changed only input hashes.
Earlier negative results stand.

No caller registration or gate. Failures, unwind, real callbacks and
multi-level trees remain outside these fixtures. Next isolate how the
allocator choice and row moves affect the 58-byte excess.
