# RE-011 #3922 · Fee-history range cancellation

Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component evm-rpc. MIT, base 01977902f9. Can the archive request's
cleanup and its parent calculation be reproduced together with a
three-reader store held across an inclusive range read?

## Reproduce

Run at the repository root on Linux x86-64 with Python 3.12.3,
pyelftools 0.33, GNU binutils 2.42, rustc 1.95.0 (59807616e), and the
[archive harness](../RE-011-i3922-store-range/harness/Cargo.lock)
dependencies cached. Static only. Neither the probe nor the node runs.

```sh
set -eu
d=research/work-items/RE-011-i3922-fee-range-drop
(cd "$d" && sha256sum -c MANIFEST.sha256)
RAYON_NUM_THREADS=4 python3 -B "$d/rebuild.py" >work/fee-range-replay.log
cmp "$d/offline.log" work/fee-range-replay.log
for p in 2a20170:2a201ce 2a20368:2a20558 2a2192e:2a2197c 29eaf30:29eb241 29ead00:29ead56 29f1000:29f1080 29e99b0:29e9a0d 29e4c10:29e4cce 29e7380:29e746b 29f5570:29f55a2; do
    objdump -d -Mintel --start-address=0x${p%:*} --stop-address=0x${p#*:} artifacts/node/115/hl-node
done
```

The replay adapts the MIT receipt-collector comparison. Use --write to
generate the unplaced object bodies and records, --register to submit the
two new extents through the shard writer. It copies the locked range
harness under work/, substitutes two Reader fields for the original
80-byte pad, uses a separate [Arc witness](arc.rs) for the shared handle,
and replaces the entry point with [outer.rs](outer.rs). Cargo uses the
same manifest and lock, edition 2021, release ThinLTO, overflow checks
and 16 codegen units. The probe takes the addresses of five drop
functions. The compiler arguments in [rebuild.py](rebuild.py) include
save-temps, linker=true and LLVM inline threshold 180.

## Evidence

- Change types: non-ui
- Runtime logs: [Offline output](offline.log), [unplaced compiler bytes](rows.bin) and [FDEs, xrefs, bindings, LSDA, controls and input hashes](records.json).
- Test results: Two builds per configuration agree. The four-reader control preserves both extents but changes the state and reader offsets. The 93-byte body differs at offsets 6, 18 and 28 outside relocations. The 785-byte body also changes its cleanup flag offsets. Shortening, changing the first opcode, removing a field and shifting a binding each fail on all seven FDEs.
- Proof of change: The calculation at 0x29eaf30 and range future at 0x29e99b0 each have one qualifying FDE among 22 and 189 of their respective lengths. The same build matches the five previously registered helpers below.

Addresses are ELF VAs with exclusive ends. The [previous cancellation
probe](../RE-011-i3922-fee-cancellation/) left the child called at
0x29ead18 opaque. The vtable at 0x6445590 leads to 0x29ead00, which
passes the calculation at +0x48 to 0x29eaf30. The integrated probe also matches the outer handler destructor. The same calculation destructor is
called at 0x2a2086d and 0x2a21be6. Its state byte is at +0x2a0.
State zero owns the original optional percentile vector at +0x10.
The signed minimum and zero skip release. Otherwise the byte count
is eight times capacity.

In state 3 the calculation owns the range future at +0xf8. Its drop
is inlined here. The two state tests at +0x298 and +0x280 and the
reader and store at +0x190 and +0x118 have exactly the offsets below
plus 0xf8. Next the loop starting at 0x29eafa9 frees 16-byte elements
in 24-byte vectors. Its exceptional counterpart calls 0x29f1000.
The four single-level allocations at +0xc8, +0xb0, +0x98 and +0x80
scale by 8, 16, 8 and 16 respectively. The optional vector now lives
at +0x60. Six flags are cleared at +0x2a1 through +0x2a6. The Rust
model holds the percentile input and five output vectors across the
await and moves them on success. Element meanings are inferred from
[the fee-history poll](../RE-011-node115-fee-history-whole-future/).

The poll at 0x2a1fd20,
slot +24 of 0x6445590, saves four words at +0x140 through +0x158.
At 0x2a201a7 unsigned high below low exits before lookup. The call
at 0x2a201c9 targets 0x2a06530. The successful path populates +0x160
through +0x1d7 and passes that address as the store at +0x2c0.
The poll at 0x2a20457 passes the frame at +0x1d8 to the
[inclusive reader](../RE-011-i3922-store-range/). The return tag
0x29 selects suspension. The landing path at 0x2a21972 loads the saved
+0x140 pointer and calls 0x29e99b0 at 0x2a21977.

The standalone range destructor tests +0x1a0 and +0x188 relative to that pointer,
corresponding to +0x2e0 and +0x2c8 in the parent. Only outer state 3
owns the store. Only when both states equal 3 does it also drop the
reader at +0x98. The store at +0x20 is released even if the reader
drop unwinds. The direct calls at 0x2a20547 and 0x2a20553 and the
unwind pair at 0x2a2193e and 0x2a2194f corroborate these destinations.

| Complete FDE | Role | Raw equal | Outside RELA | LSDA sites |
| --- | --- | ---: | ---: | ---: |
| 0x29ead00..0x29ead56 | Prior handler | 76/86 | 74/74 | 2 |
| 0x29eaf30..0x29eb241 | New calculation future | 707/785 | 705/705 | 5 |
| 0x29f1000..0x29f1080 | Nested rewards | 120/128 | 120/120 | 0 |
| 0x29e99b0..0x29e9a0d | New range future | 73/93 | 73/73 | 4 |
| 0x29e4c10..0x29e4cce | Store | 152/190 | 150/150 | 5 |
| 0x29e7380..0x29e746b | Reader future | 207/235 | 207/207 | 4 |
| 0x29f5570..0x29f55a2 | Reader | 42/50 | 42/42 | 0 |

## Implementation and limits

All frame programs and exception tables agree. Ten PLT32 and 15
GOTPCREL signed four-byte fields in the new bodies are placed using the
object addends and checked destinations. No relaxations. Zero raw-equal
and two relocation-qualified new windows, 780/878 raw and 778/778
unmasked. Both are attributed to the RPC-specific async functions
following the outer handler precedent. No extra credit for shared
drop glue. No gate change. The store and reader drops have five and eight masked
candidates respectively. Direct call bindings select the copies above.

The store releases three byte vectors and decrements references at
+24, +64 and +104. Last-reference paths use slot 0x64e20f0 targeting
0x1697b60. Keeping Arc in the local crate produced a 187-byte store
and 233-byte reader future with direct calls. Moving that instantiation
to the rlib recovers the indirect references. Handle is a layout witness
only. Its destructor does not model the database. The typed acquisition,
concrete request ABI, dynamic join cleanup, allocator, panic and unwind
runtime, original crate partition, whole ELF and component denominator
remain open. The selector, range bounds and result construction in the probe
are layout witnesses. Only cleanup is compared. Next complete the
receipt clone at 0x234ae90 on the successful path.
