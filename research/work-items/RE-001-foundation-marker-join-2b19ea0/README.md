# RE-001 #3906 · Marker join release 0x2b19ea0 and reader 0x2b157b0

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation allocation, Tokio 1.53.1 dependency. Reference 384836c2c7
plus the [unit marker poll](../RE-001-foundation-discard-2b2b3f0/).
Static analysis only. No gate change.

## Evidence

Which join release function shares the unit marker poll's Stage
and Cell? The 80-byte table at ELF VA 0x644a140 has seven relocated
function pointers followed by the three words 88, 32 and 48.
Locate its object counterpart by the relocation to the compiled
poll, then follow every R_X86_64_64 entry with zero addend. The
pointer at 0x644a160 gives the answer. The full task table agrees
in both independent builds.

| Offset | Task operation | Target VA | Bytes | Raw equal |
|---:|---|---|---:|---:|
| 0 | poll | 0x2b2b3f0 | 1262 | 1033 |
| 8 | schedule | 0x2b2d620 | 21 | 17 |
| 16 | dealloc | 0x2b2d3a0 | 68 | 52 |
| 24 | try_read_output | 0x2b15f60 | 348 | 308 |
| 32 | drop_join_handle_slow | 0x2b19ea0 | 670 | 567 |
| 40 | drop_abort_handle | 0x2b17330 | 128 | 100 |
| 48 | shutdown | 0x2b2dfd0 | 200 | 168 |

The poll packet checks slot zero. This replay requires its exact
object body and checks the other six bodies and their destinations.
Of these seven slots, only [0x2b19ea0, 0x2b1a13e) is registered here. FDE 0x117ede4,
LSDA 0x2625e8. All 84 LSDA bytes agree. The comparison follows the
personality slot, CIE pointer, start and LSDA pointer separately
from the rest of the CIE and FDE. The 670 bytes include 25 fields
of four bytes each (11 GOTPCREL, 6 PC32, 5 PLT32, 2 TPOFF32 and
1 GOTTPOFF). After checking the three TLS opcode bytes and offsets
-0x1130, -0x460 and -0x458, 567/567 remaining bytes agree.

## Output reader of the result-returning marker

The [other marker poll](../RE-001-foundation-marker-poll-2b27960/)
at 0x2b27960 heads table 0x6449740. Its +24 slot at 0x6449758
points to [0x2b157b0, 0x2b15920), FDE 0x117dc78, LSDA 0x261e4c.
The one-unit build produces 369 bytes, loading the payload separately
on two branches. Four units with default inlining emit a five-byte
raw forwarding function and a separate 368-byte Harness::try_read_output.
The latter agrees with the entire target FDE. All 328 bytes outside
the ten fields (five GOTPCREL, two PC32, three PLT32) and all
52 bytes of exception data agree.

The reader calls can_read_output through 0x64dfe80. Its repeated
poll panic string and task/core.rs:427:22 match. At 0x2b1590d cleanup
calls 0x2aade80. Multiple codegen units contain different versions
of Stage. The verifier requires the definition in the exact section
named by the reader's relocation. This yields 192/192 bytes outside
fields for the 208-byte result Stage. The unit Stage in the first
table is 186 bytes. Redirecting the call to that Stage fails, as
do all 368 individual low-bit flips and both length controls. Only
the reader adds a window here. The Stage already has a copy entry.
The four-unit wrapper and full linked placement remain unclaimed.

Together these two new dependency windows have 895 raw equal bytes
out of 1,038, with 895/895 equal outside checked fields. No other
slot or destructor contributes to these totals.

## Interpretation of the join release

At 0x2b19ec3 bit 0x08 must be set. The failure location is
task/state.rs:387:13. Bit 0x02 selects the mask. The lock cmpxchg
at 0x2b19edc clears 0x08 on completion and clears 0x1a otherwise,
retrying at 0x2b19ec0. This corresponds to Tokio's
transition_to_join_handle_dropped in runtime/task/state.rs.
The completed path calls the Stage destructor at 0x2aad5d0 from
0x2b19f67. The test of bit 0x10 at 0x2b19fad governs release of
the waker. The reference count failure uses task/state.rs:502:9.
The last-reference path calls the same Cell drop as the poll,
0x2aae3b0. Shutdown shares the poll's cancellation and completion
symbols too. These results bind the task operations to this capture
layout. The original type name, dynamic waker and panic payload
destructors, recursive helper closure, unwind data of the other
slots except poll, and whole-program identity remain open.

## Controls

The peer at 0x2b1ba90 agrees outside the same fields. Resolving its
operands at its own VA changes exactly the two Stage calls at +0xc8
and +0x1a5 to 0x2aade80 and the Cell call at +0x159 to 0x2aaf040.
The verifier rejects either redirection even when the field-only
comparison passes. No peer credit. All 670 individual low-bit
flips, a truncation and an extension fail. [offline.log](offline.log)
includes both runs, resolved operands and body hashes. Next determine
the waker table reaching the indirect call at 0x2b19fc0.

## Reproduce

Use the two fresh build directories from the poll packet, including
its replay. Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, binutils 2.42.
The poll's build.sh compiles the blocking rlib with opt-level 3,
one codegen unit, overflow checks and LLVM inline threshold 240
before the ThinLTO driver. No linked executable is run.

```sh
p=research/work-items/RE-001-foundation-marker-join-2b19ea0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in "$PWD"/work/discard-{A,B}; do bash "$p/read.sh" "$d"; done
python3 "$p/replay_join.py" work/discard-{A,B}/discard >work/join.log
cmp "$p/offline.log" work/join.log
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
objdump -d -Mintel --start-address=0x2b19ea0 --stop-address=0x2b1a13e artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2b157b0 --stop-address=0x2b15920 artifacts/node/115/hl-node
```

Use --write to regenerate the compiled bodies.bin and census.json.
