# RE-009 #3923 · Which end step does the catch-up engine run at startup?

Component ABCI. Static Linux x86-64 node #115 analysis against
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Build inputs from 7f21f18d2f99514a8d8d5c84635931ecb883bada. Addresses
are ELF VAs, ends exclusive. The new comparison covers the whole
constructor, including its two unwind paths. No gate change.

## Observations

The [non-validator poll](../RE-008-catchup-initial-state-115/README.md)
at 0x2b1df60 calls 0x2d275d0 at 0x2b1e1f8. It supplies the tag 2, a
pointer at input +0x420, a shared counter at +0x428 initialized from
the pointee's +0x28, and zeros in the two bytes at +0x430 and +0x431.

0x2d275d0 saves the four fields and passes the original input to
0x38c6590 via 0x64e80e8. The [registration helper](../RE-001-node115-residual-engine-fill/README.md)
produces 0x450 bytes. The constructor moves these to offset 0,
the two pointers to +0x450 and +0x458, and the two flags to +0x46c
and +0x46d. It seeds +0x460 with 0xf6401a and zeroes +0x464..+0x46c.
At 0x2d2766f it calls **0x2d25620**, the same function that 0x2d23610
calls at 0x2d24ed9. It copies out 0x470 bytes after disposing of the
step result. A leading qword equal to 1 << 63 skips both frees.
Otherwise each nonzero capacity at offset 0 or 24 releases the
following pointer through slot 0x64df4a0, with flags zero.

If registration unwinds, the constructor decrements the shared strong
count, takes the slow release on zero, then drops the box. If the
first end step unwinds, the constructor drops the whole engine.
In that case the drop order is box, shared counter, registered storage.
Both paths resume through 0x63f0a50. A second unwind goes through
0x64df4c0.

## Reconstruction and comparison

[probe.rs](probe.rs) uses a boxed exchange, Arc of AtomicU64, optional
[tracking layout](../RE-001-engine-cleanup-38f92a0/engine.rs),
a six-word registration token and a three-word time. These types are
inferred. The two vectors in the exchange use the observed offsets
and strides in 0x2e02d90. Remaining exchange contents, row cleanup,
registration and the end step are opaque. Ownership of the tracking
input passes in place on both success and unwind. Moving that field by
value in an early probe produced an extra copy. Returning an optional
128-byte record with two owned strings generates the two independent
deallocations.

| FDE range | Raw equal | Equal outside fields | Placed | Equal outside fields among same-length FDEs |
| --- | ---: | ---: | ---: | ---: |
| 0x2d275d0..0x2d27712 | 280/322 | 278/278 | 322/322 | 2/160 |
| 0x2e04380..0x2e043f4 | 88/116 | 88/88 | 116/116 | 1/2,135 |

Only the constructor receives a new ABCI window. The [cleanup](../RE-001-node115-foundation-boxed-state-arc-drop/README.md)
already has a window. The second constructor match, 0x5a08f80,
uses the same unplaced bytes. Its step at field +160 targets
0x5a07ec0, cleanup +274 targets 0x5a59a70, and box drop +304
targets 0x5a57e10. Field +296 uses another GOT slot for the same
slow release at 0x5a8c0f0. These four bindings separate the
two constructors. 0x5a08f80 receives no credit here.

[check_constructor.py](check_constructor.py) builds the upstream
Arc release as an rlib with shared generics, then the probe with
ThinLTO, four codegen units and object emission only. The
[unplaced functions](bodies.bin) and [comparison](census.json)
retain every ET_REL field, raw mismatch, decoded caller and unwind
record. The checker resolves each PLT32 and GOTPCREL operand
independently. All 18 fields are four bytes with addend -4. The
CIE, decoded CFA program and LSDA agree with personality binding
rust_eh_personality to 0x5cad7b0. The constructor's object has
four more trailing CFA padding bytes. Matching personality
and call targets does not establish their internals.

Two fresh builds agree. Changing the date seed by one changes
byte +125. The checker flips the low bit of every function byte,
rejects shifted destinations in masked fields and checks a short
frame. The Rust test drives both initial result variants and both
unwind paths, including the final reference count and drop order.
The only executions are of independently built tests. Captured
block behavior, the complete end step, state destructor closure and
whole-ELF equality are outside this comparison. The next question
is which branches of the shared end step the poll can reach.

## Reproduce

Run from the repository root on Linux x86-64 with the versions in
[offline.log](offline.log). Initial generation added --write to the
comparison command. No Cargo dependencies or target execution.

```sh
d=research/work-items/RE-009-node115-abci-catchup-constructor
mkdir -p work
{
  rustc +1.95.0 -V
  python3 -V
  python3 -c 'import capstone;print("capstone",capstone.__version__)'
  sha256sum artifacts/node/115/hl-node
  python3 -B "$d/check_constructor.py"
} > work/constructor.log
diff -u "$d/offline.log" work/constructor.log
python3 -B -m unittest discover -s tests -p 'test_abci_catchup_constructor_115.py' -v
objdump -d -Mintel --start-address=0x2d275d0 --stop-address=0x2d27712 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2e04380 --stop-address=0x2e043f4 artifacts/node/115/hl-node
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
