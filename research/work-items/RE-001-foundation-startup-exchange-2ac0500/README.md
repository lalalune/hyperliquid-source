# RE-001 #3906 · Startup exchange cancellation at 0x2ac0500

Foundation allocation, rust-core dependency. Linux x86-64 node #115
artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF VAs, ends exclusive. Base 176dfdc5d1 with the
[startup cycle](../RE-001-foundation-startup-cycle-2a94e10/) probe.
Can a single concrete future replace both the 156-word Exchange and
the opaque deadline in that experiment without changing the 4 KiB cycle?

## Evidence

The cycle calls at 0x2a94f22. The deadline calls at 0x2a991ab with
argument +0x70. Two additional tail jumps at 0x2aaa199 and 0x2aaa1a5
pass different offsets. See offline.log for the instruction bytes.
The complete drop FDE at 0x1179e4c covers [0x2ac0500,0x2ac0703).
An unsigned test of byte +0x17e minus three skips the jump table for
all but states 3 through 6. Each table entry at 0x603d7c is a signed
32-bit displacement from the table base. Names below describe the model.

| State | Destination | State-dependent cleanup |
| --- | --- | --- |
| 3 | 0x2ac052a | If +0x270 is 3, tail-call 0x2a9e630 on +0x1c8 |
| 4 | 0x2ac05ca | If +0x4d8 is 3, check +0x4c0 for write at +0x1d8 and release the frame with capacity at +0x198 |
| 5 | 0x2ac054d | If +0x401 is 3, +0x200 selects header at +0x208 (3) or payload at +0x240 (5), the latter releasing a buffer with capacity at +0x218 and clearing +0x201 |
| 6 | 0x2ac0584 | If +0x218 and +0x210 are 3, release the clock owner at +0x1a8 then the timer at +0x1b0 |

States 4 and 5 converge on stream cleanup at +0xd8 and clear +0x17c
even on unwind. The write, header, payload and stream destinations agree
with the [gossip comparison](../RE-012-node115-gossip-exchange-drops/).
The timer and two Arc targets agree with the startup cycle.

## Implementation and comparison

exchange.rs models a guarded dial, send and receive followed by a separate
delay. A second conditionally initialized value after the stream goes out
of scope gives the compiler an additional drop flag. The type, purpose and
source expression responsible for this byte remain unknown. The probe
checks the 1,248-byte future and 4,096-byte parent sizes at compile time.
The model uses layout stand-ins and never polls or performs I/O.

Two clean builds give the same complete STT_FUNC. Of one new window,
zero are raw equal, one qualifies and zero remain unmatched. 441/515
bytes agree raw and all 439 outside 19 four-byte RELA fields agree.
census.json retains offsets, types, symbols, addends (-4), destinations,
raw differences and the 80-byte exception table at 0x25bc9c. The replay
resolves the PC32 table reference and independently checks the four
object PC32 addends minus their slot offsets against the ELF destinations.
It checks PLT32 calls and jumps, GOTPCREL slots and their RELATIVE
values. The CIE and FDE compare except the personality, CIE reference,
initial PC and LSDA fields, whose referents are checked separately.

The same object links the drop symbols for the cycle (507 bytes),
deadline (124), operation and delay (96). The three existing bodies
also qualify with matching exception tables. No repeat credit.
Only one of nine 515-byte FDEs in [0x28182e0,0x372eed0) qualifies.
No second registration for the similar out-of-lane body at 0x5a55a90.
Every single-byte low-bit change, all 19 field redirects, a one-byte
shift, shortening and extension fail the combined checks. Rotating
the table and all 16 single-byte low-bit changes fail separately.
Omitting the second owner changes stable byte 7. Saving a plain bool
instead changes bytes 321 and 502. Both preserve all three enclosing
or shared drops and the operation's length.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7, GNU c++filt and rustc 1.95.0.
build.sh uses the existing probe rlibs, optimization 3, overflow checks,
16 final codegen units, ThinLTO, save-temps and a no-op linker. Static only.

~~~sh
p=research/work-items/RE-001-foundation-startup-exchange-2ac0500
bash "$p/build.sh" work/exchange-a
bash "$p/build.sh" work/exchange-b
python3 "$p/verify.py" work/exchange-{a,b} >work/exchange.log
cmp "$p/offline.log" work/exchange.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
~~~

Initial generation adds --write to verify.py, then uses --register with
census.py and make catalogue. The packet checks leaf entry addresses
and extents only. It leaves their implementations, poll behavior, other
callers, dynamic layout, vtables and whole-ELF identity open. No gate
change. Next test the counterpart transfer and its deadline at 0x2aa3f90
together under the same cycle.
