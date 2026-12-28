# RE-002 #11364 and RE-001 #3914 · BOLE simulator frame

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component l1-shared. All addresses are ELF virtual addresses. Static only.

## What changed at 0x5491190

The prior [four-function replay](../RE-001-i3914-bole-unwind/) measured
88 bytes in the Rust FDE and 84 in the node. Its original negative
result is preserved. In the [simulation probe](../RE-001-i3914-bole-three-attempt-5491190/),
moving the existing two-user drop consumer from sim.rs to user_state.rs
puts a 60-byte FDE before the simulator under the same CIE. The simulator
can now end on an eight-byte boundary with an 84-byte FDE. The compiler
itself emits the shorter record. The 176-byte exception table and all
27 call sites still agree. No trimming, padding mask or frame rewrite
is used. This does not establish the original code-generation unit layout.

[build.py](build.py) stages only this probe. The three observed source
coordinates are explicit inputs. It sets the equity call at
l1/src/bole/user_state.rs line 239 column 44 and invokes the arithmetic
macros at l1/src/qtys/mod.rs line 835 and l1/src/qtys/impl_wei.rs line 6.
rustc emits the records. This is a placement experiment, not evidence
of the original source text. The five resulting references include two
to the same addition location and one to the Rust B-tree source. All
five nested records and seven floating-point constant references agree.
The 4,772 unplaced code bytes have the same digest as the earlier
simulation. 4,547 agree raw and all 4,536 fixed bytes agree outside 59
four-byte compiler relocations. [simulation.tsv](simulation.tsv) retains
the other 47 references as code or slot addresses. The stand-in bodies
are still open. This adds no code or data windows.

## Validation

The earlier probe set was rebuilt twice on this checkout. Its original
three equal records are reused directly. For the fourth the new
[compiler archive](simulation.json.xz) was reproduced in two fresh builds.
[replay.py](replay.py) reparses the compiler CIE, frame instructions,
personality, exception tables, sites and filters and checks them against
the target, then checks placement with the existing data-window reader.
The four results cover 540 FDE bytes and 444 exception bytes including three alignment bytes per table (432 parsed bytes), with
66 call sites in all. [offline.log](offline.log) shows the digests.
The previous 88-byte frame fails the new check. Changing each location
line independently also fails. No ownership or gate change.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-l1-bole-3914
python3 -B research/work-items/RE-001-i3914-bole-unwind/verify.py --rebuild
d=$(mktemp -d work/sweep54.XXXXXXXX)
python3 -B "$p/build.py" "$d"
python3 -B "$p/replay.py" "$d"
python3 -B -m unittest discover -s tests -p test_l1_shared_bole_unwind_115.py
```
