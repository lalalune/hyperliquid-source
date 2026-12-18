# RE-008 #3926 · Counted input of the paired consensus worker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Consensus, source baseline e0247d89ff plus the sibling
RE-008-i3926-links-drop-5a3abe0 packet. Can the input destructor be
reproduced with the same Rust type that matches the enclosing worker?

## Evidence

All addresses below are ELF VAs. Vtable 0x64b8f00 binds destructor
0x5a3abe0 and poll 0x5a7d380. The poll references the panic location
node/src/consensus/server.rs 167:55. It calls 0x5819f10 twice at
0x5a7d558 and 0x5a7d5a3. Its cleanup calls 0x5a55820 at 0x5a7dace.
The enclosing destructor calls this same function in both live states.
The verifier follows the constructor's object vtable and checks those
two calls against a single input drop symbol.

The complete .text FDE [0x5a55820,0x5a55a88) takes the input at RDI.
It closes the channel, notifies waiters and releases a retained waker
through an indirect call at 0x5a558fe. The two loops contain four calls
to that same queue pop at 0x5a5590a, 0x5a55960, 0x5a55974 and 0x5a559bc.
A signed first-word comparison with 0x8000000000000002 excludes both
lower sentinels. Each value subtracts two from the channel semaphore
at +0x1c0, with a borrow going to abort. Each loop checks the tag again
and skips freeing a zero-capacity buffer. The unwind edge at 0x5a55a3f
calls 0x5aab990 with the three saved references. Last-reference paths
use slots 0x64e6ef8 and 0x64e6eb0 for the channel and counter.

## Implementation and comparison

The independent Rust probe uses the sibling packet's Input and worker
unchanged. The two loops correspond to Guard::drain and the guard's own
drop in src/net-utils/vendor/tokio-1.53.1/src/sync/mpsc/chan.rs.
The queue pop reads a 24-byte element. The matched model uses Vec<u8>.
The destructor alone cannot distinguish this from String. In particular,
the earlier batch-15 channel comparison uses String at 0x5a8d2f0.

One new FDE, 561/616 raw bytes and 548/548 outside 17 four-byte object
relocations. The six PLT32 and eleven GOTPCREL operands all have addend
-4. Checking repeated symbols, target destinations and GOT bindings then
placing these fields gives 616/616. The verifier compares the object
and linked unwind records with #115, including CFA, CIE, personality
and LSDA. It flips one bit at each byte position and rejects both
one-byte extent changes. The sibling build had 578 bytes. Holding the
new thresholds fixed and omitting forced imports yields 656.

This build also reproduces the enclosing 329-byte destructor, 155-byte
guard, 492-byte pop, 296-byte channel release and 30-byte last-counter
release after relocation.
These contribute no additional windows. The pop's panic location agrees
on the list.rs suffix and line 416 column 45. The full paths differ
in length (65 target, 41 probe). The log retains raw hashes, differences,
edge destinations, unwind details and compiler diagnostic counts.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, GNU ld 2.42
and rustc 1.95.0 (59807616e, LLVM 22.1.2), run the following twice
with fresh output directories. Cargo uses the locked offline net-utils
dependencies. The worker uses four codegen units at opt-level 3 with
overflow checks and inline threshold 150. ThinLTO uses threshold 225,
import limit 600 and forced imports. LLVM alwaysinline is applied to
the monomorphized Tokio Chan destructor in the probe. The automatic
inlining control drops just that attribute. These are probe settings.

```sh
set -e
p=research/work-items/RE-008-i3926-input-drop-5a55820
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/input-drop-$n
    bash "$p/build.sh" "$out"
    python3 -B "$p/census.py" "$out" > "$out/result.log"
    cmp "$p/offline.log" "$out/result.log"
done
objdump -d -Mintel --start-address=0x5a55820 --stop-address=0x5a55a88 artifacts/node/115/hl-node
```

Both builds produced the same offline.log. Forced imports also request
external functions without LLVM bodies. rustc exited successfully and
reported 353 unavailable imports across 42 symbols including jemalloc,
libc and unwind functions in probe/import.log. The linker permits
unresolved symbols. All comparisons are static. Neither the probe nor the captured node was run.

## Results and limitations

With automatic inlining the channel Arc slow path is 330 bytes. The
explicit inline build matches 0x5a8d2f0 with 277/296 raw, 272/272
outside six fields and 296/296 placed. Its unwind records also agree.
That path reaches the same 0x5819f10 pop symbol as both drain loops. The waker's concrete
vtable, payload type, remaining poll logic, complete data placement and
component denominator are open. No gate change. Next follow the 40-byte allocation
at 0x5a7d633 into the two sender paths in the poll.
