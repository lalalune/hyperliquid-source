# RE-009 #3923 · Queued execution on the compact pruning path

Component abci, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c8e8e0a216 with the [begin-compact probe](../RE-009-abci-begin-compact/compact.rs)
whose source hash is pinned in [census.json](census.json).
Why did the join's execute reference fail the earlier helper check?
One rayon-core dependency. No gate change.

## Evidence

ELF VAs, exclusive ends. The step at 0x54b8710 references
`prune_book_empty_user_states`. The call chain from 0x54b87ff
through 0x5b35340, 0x5942dc0, 0x5428fe0 and 0x5aabf80 selects
0x59dd7b0. Both execute references in that join (+0xe0 and +0x265
operand offsets) resolve to the entire FDE [0x565e5f0, 0x565e8fa).
The two PC32 relocations in the compiled join name the same
StackJob::execute symbol. The verifier follows that symbol directly.

* The job reads four words then clears the first at +0x1d. A null
  first word branches to unwrap_failed using the Location at
  0x64ab630. The probe agrees by file and position at
  rayon-core/src/job.rs:119:46. The call at +0x83 reaches
  0x5b34860, shared with the join and the inline job at 0x5447e40.
* Success sets the result tag to 1. The panic arm at +0x2b0 cleans
  up a caught panic, updates the counts and sets tag 2. At +0x1a8
  the job writes its result starting at +0x20. The latch exchange
  at +0x1f0 installs 3. Only previous state 2 calls 0x5bc0de0,
  which separately qualifies against wake_specific_thread.
* The panic payload's indirect destructor at +0x17c remains
  unbound. Registry, Arc cleanup, allocator and panic slot
  destinations are checked without claiming their implementations.
  The current-worker accessor and the 978-byte slice loop still
  fail their helper comparisons. Application types remain inferred.

## Implementation and comparison

The earlier [compact report](../RE-009-abci-begin-compact/census.json)
records both execute bindings as false. The optional TLS recognizer
in tools/byte_progress.py reports `Unexpected TPOFF32 instruction`
for this instruction schedule. [offline.log](offline.log) preserves
that negative result. Between the decrement and the flag clear
the target saves RAX at RSP+32 and RDX at RSP+24. The shared
recognizer covers adjacent instructions or one RDX save to R12.

[verify.py](verify.py) requires the exact 28-byte sequence at
+0x2c4 in the object and the target, including both intervening
stores. It checks the two four-byte TPOFF32 fields at +0x2c9 and
+0x2db against the same LOCAL_PANIC_COUNT symbol, RELA addends
0 and 8 and FS displacements -1120 and -1112. The registry uses
the ordinary kind 23 fields. Reproduce the separate instruction
and displacement checks with the packet verifier. No relaxed
or rewritten opcode is accepted.

Two builds give identical [complete object bytes](bodies.bin)
and records. 722/778 raw bytes agree and 706/706 agree outside
18 four-byte relocations. The other 16 are PC32, PLT32 and
GOTPCREL with addend -4. CFI and LSDA agree after personality
binding to 0x5cad7b0. Flipping the low bit of each byte in turn
leaves 72 mask survivors, 64 after TLS and zero after destination
replay. This checks consistency with observed placement only.

The equal-length FDE census also finds 0x2a10bb0, 0x2a15fb0 and
0x56629a0. All three call different helpers. The first two also
use a different Location address. Each of the five substitutions
passes masking and TLS but fails placement. No peer, helper,
vtable, complete ELF or runtime credit. Next isolate the 0x5b34860
split path and its grow_one call through 0x64e4d18.

## Reproduce

Linux x86-64, Python 3.12 and repository analysis dependencies.
From the repository root. Same locked offline build as begin-compact,
Rayon 1.10.0, rayon-core 1.12.1, tikv-jemallocator, rustc 1.95.0,
LLVM 22.1.2, edition 2024, opt-level 3, overflow checks, eight
CGUs, PIE, ThinLTO, staticlib and saved objects. No captured
program or probe runs.

```sh
d=research/work-items/RE-009-abci-begin-queued
taskset -c 0-3 python3 -Bu "$d/verify.py" >work/job27fresh.log
cmp "$d/offline.log" work/job27fresh.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x565e5f0 --stop-address=0x565e8fa artifacts/node/115/hl-node
```

To register on a base without this window run `bash "$d/register.sh"`,
stage the packet, then run `make catalogue`.
