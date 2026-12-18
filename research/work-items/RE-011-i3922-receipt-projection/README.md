# RE-011 #3922 · Fallible block receipt projection

Component evm-rpc. Linux x86-64 hl-node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bc3e54805f. MIT. What happens between the [40-byte input collection](../RE-011-i3922-receipt-collector/)
and cleanup of the block receipt result? Five new dependency FDEs.
No gate change.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33 and binutils 2.42. Use the offline
cache for the [server macro lock](../RE-011-i3922-evm-rpc-server-macro/Cargo.lock).
The probe imports jsonrpsee-types 0.26.2 and tikv-jemallocator 0.6.0
plus alloy-consensus and alloy-rpc-types-eth 2.1.1
from this build. [rebuild.py](rebuild.py) records all arguments and adapts
the preceding collector comparison. Edition 2021, -O, overflow checks,
16 codegen units (one for the separate envelope drop, eight for the receipt cleanup), ThinLTO, save-temps and linker=true. Static only.

```sh
set -eu
d=research/work-items/RE-011-i3922-receipt-projection
(cd "$d" && sha256sum -c MANIFEST.sha256)
RAYON_NUM_THREADS=4 python3 -B "$d/rebuild.py" >work/receipt-projection.log
cmp "$d/offline.log" work/receipt-projection.log
for p in 2a238e0:2a2487f 2784a20:2784bcb 231c200:231c57e 29e6570:29e6674 29e3f40:29e422c 29e6200:29e6563 2311260:2311352 230bfa0:230bfda 294cfc0:294d432; do
    objdump -d -Mintel --start-address=0x${p%:*} --stop-address=0x${p#*:} artifacts/node/115/hl-node
done
```

Use --write to regenerate records and bodies. Use --register for the
five new windows through the shard writer. Neither executable is run.

## Evidence

- Change types: non-ui
- Runtime logs: [Replay](offline.log), [unplaced object bodies](collect.bin) and [hashes, raw differences, references, negative controls and exception sites](records.json).
- Test results: Two builds per configuration agree. All fifteen comparisons reject a shortened body, changed opcode, omitted relocation and an off-by-one placement. A source variant changes the capture count and moves the log field.
- Proof of change: Four previously unregistered, unique matches among the same-length #115 FDEs. The fifth new comparison has three other masked matches. The ten helper comparisons are corroboration only.

ELF virtual addresses, exclusive ends. The poll at 0x2a238e0 is slot +24
of 0x6445638. It first calls 0x231d650 at 0x2a241d9. The instructions
at 0x2a2427f and 0x2a24298 form end pointers with strides 336 and 40.
Six pointers follow the iterator state at stack offsets 0x7c8 through
0x7f0. The call at 0x2a24349 takes this 120-byte input and writes to
rsp+0x268. The exceptional path at 0x2a24834 destroys that result.

| ELF extent | Rust role | Raw equal | Outside RELA | Matches |
| --- | --- | ---: | ---: | ---: |
| 0x2784a20..0x2784bcb | try_process | 387/427 | 387/387 | 1 of 80 |
| 0x231c200..0x231c57e | Vec specialization | 822/894 | 814/814 | 1 of 20 |
| 0x29e6570..0x29e6674 | Result drop | 232/260 | 232/232 | 1 of 81 |
| 0x29e6200..0x29e6563 | Nested ControlFlow drop | 791/867 | 791/791 | 1 of 10 |
| 0x29e3f40..0x29e422c | Envelope drop | 628/748 | 624/624 | 4 of 40 |

At 0x2784a33 the residual starts with tag 3. The call at 0x2784aa7
collects the vector. If the tag remains 3, the result contains the
vector. Otherwise the function transfers the 56-byte error and releases
the partial vector, calling 0x2311260 at offset 88 in each 576-byte
element. A panic in collection tests the residual before calling
0x2780300. Result cleanup at 0x29e6570 tests the same tag and uses the
same offset and stride on both normal and unwinding loops.

The collector calls 0x294cfc0 at 0x231c228 and 0x231c407. Both 16-byte
comparisons use 0x455730 (little-endian 3), confirmed against the
compiled constant. Initial exhaustion yields length and capacity zero
with aligned sentinel 16. The first allocation requests 0x900 bytes
for four entries. The growth call at 0x231c4c8 passes one additional
entry, alignment 16 and stride 0x240. The unwind path at 0x231c565
calls 0x22fa780 for the partial output.

## Implementation and comparison

[collect.rs](collect.rs) uses an owned transaction iterator zipped
with a borrowed receipt slice, enumeration and a moving closure. The
result collects into Result<Vec<Reply>, ErrorObjectOwned>. The input and
reply models capture layout and ownership. The six references stand in
for the observed pointers. The non-inlined mapper and field destructors
are opaque. Their bodies receive no credit. The earlier-field control
retains the 576-byte stride but moves the field from 88 to 80 and takes
five captures. It yields a 411-byte try_process, 99 unmasked differences
in the 894-byte collector and one in the 260-byte destructor.

### Receipt and log cleanup

At 0x294d407 the mapper calls 0x29e6200 on the unwind path.
[logs.rs](logs.rs) takes the address of the destructor for nested
ControlFlow over the published TransactionReceipt. It matches the full
body including the outer niche test and five receipt arms. The four
table entries at 0x600a60 resolve to offsets 62, 352, 160 and 256
respectively. Tags above 3 use the fifth path. Taking the address
of the inner receipt destructor as well leaves a 19-byte wrapper
instead of the 867-byte inlined body.

Both result cleanup calls at 0x29e65b0 and 0x29e6640 target 0x2311260.
The same probe reproduces this 242-byte Vec of RPC logs destructor
and the 58-byte log destructor at 0x230bfa0. All five exceptional
loops in the receipt destructor and the vector unwind loop call
that same leaf. The stride is 216. The leaf tests the capacity at
+64 and frees 32 bytes per slot when nonzero, then dispatches the
bytes destructor indirectly via slot +32. The previous registrations
for the vector and leaf stand. No extra credit for either.

### Two envelope cleanup paths

[envelope.rs](envelope.rs) takes typed drop pointers for the published
EthereumTxEnvelope<TxEip4844>. One codegen unit with both payload drops
addressed separately matches 0x29e3f40. This copy is selected by three
calls from the mapper at 0x294d1e6, 0x294d303 and 0x294d41f plus seven
from 0x2a26d40. The four entries at 0x600a50 select offsets 41, 267,
83 and 235. The path above tag 3 calls 0x29f0920, the 7702 payload
drop. Tag 3 calls 0x29f0860, the 4844 payload drop. Both comparisons
also match. The envelope checks the Once state at different offsets
per variant. Its panic text at 0x602708 and location at 0x64450b8
agree with the compiled literal and futex.rs line 91 column 18. The
other masked matches at 0x3d85960, 0x4354cc0 and 0x5b11010 receive
no credit here. The previous EVM context window at 0x3d85960
already has the same unplaced body hash. The RPC copy adds a physical
extent with distinct bindings, not another unique implementation.

With 16 units and only the envelope drop addressed, the probe inlines
both payload drops. Its 1,056 bytes instead match 0x27785d0 on the
transaction iterator cleanup path through 0x2823430. Its own jump table
at 0x5f57c8, literal at 0x5f73fb and location at 0x643b6e8 agree. The
replay checks each specialization separately. No single linked object
or original compilation partition is inferred.

### Totals

Zero raw-equal, five relocation-qualified, zero unmatched among the
five selected physical bodies. 2,860/3,196 raw and 2,848/2,848 outside 30 PLT32,
41 GOTPCREL and 16 PC32 signed four-byte fields. No relaxations.
Placement at the checked references reproduces every byte. All five
frame programs, personalities and LSDA tables agree, including 49
call-site rows. The collection build also matches the iterator drop 0x2823430,
partial vector drop 0x22fa780, residual drop 0x2780300 and growth pair
0x231e050 / 0x231dc90. The iterator and inlined envelope drops have CFA padding differences.
Those rows were already registered. Equal-code alternatives are recorded
separately and excluded from credit.

## Limits

The mapping of individual fields, concrete RPC error semantics and
original source expression remain inferred. The mapped-item producer
0x294cfc0, the dynamic bytes destructor,
allocator, external memcpy and panic runtime are boundaries. No claim
of linked identity, complete vtables or component denominator. Next
compare 0x294cfc0, including the indirect conversion through slot 0x64e2248.
