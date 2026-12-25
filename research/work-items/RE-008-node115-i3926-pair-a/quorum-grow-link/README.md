# RE-008 #3926 · Wide quorum growth through jemalloc

Consensus, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d1dbdcd9904fe9ed9bf99d8c71de1db9e3d275c4. MIT probe, Rust core
and alloc retain upstream terms. Static archive only, no captured execution.

## Reproduce

From repo root, rustc 1.95.0 (59807616e), GNU ar, Python 3.12.3,
pyelftools 0.33 and Capstone 5.0.7. Direct rustc builds use the
existing vote harness and sysroot without Cargo or new dependencies.

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
z=$p/quorum-grow-link
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$z/build.sh" "$w"
python3 "$z/check.py" "$w" > "$w/check"
cmp "$w/check" "$z/trace.log"
"$w/tests" --test-threads=1
```

## Evidence

The reserve-sort replay runs first. At original ELF VA 0x22be2d5 the
wide voter collector calls 0x231e050, whose call at 0x231e0af reaches
0x231dc90. The previous 359-byte growth helper used memcpy and sized
free. The new Rust allocator overrides GlobalAlloc::realloc and uses
the existing layout flag calculation on the new size. A local rlib
still emits 239 bytes with a no-alloc-shim call. Cross-crate ThinLTO
removes that call. Both use six vote units, PIE, checked overflow, -O
and import limit 80. Two builds agree for all six vote objects per mode.

The same wide FromIterator symbol now contains the reserve edge at
relocation +0x4ec locally and +0x4fc with ThinLTO. Its 1559 and 1696
byte extents both differ from 1177. Follow the actual reserve symbol
to its own finish_grow definition. trace.log retains both rejected
growth bodies and both matched bodies. Reserve matches 130/142 raw,
growth 217/233 raw. All 375 bytes agree after S+A-P placement,
including the overflow exit, zero-size sentinel and null handling.
No masks. CIE and both complete FDEs agree after placement. Each
single-byte flip fails. All four growth GOT cells resolve via RELATIVE
to the named jemalloc catalogue bodies checked by full target hash.

The target tests old capacity at 0x231dcd7. Nonzero selects reallocation.
Both paths prefer ordinary allocation for alignment at most 16 and
at most size, otherwise use trailing zero count as flags with zero
also selecting the ordinary call. The target result stores error tag
one with zero at +8 on layout overflow, or alignment and size at +8
and +16 on allocation failure. Success stores tag zero, pointer and size.

## Limits

The allocator is an independent ABI reconstruction. No native allocator
is linked or executed. The two Rust tests exercise the original vote
harness only. No type, whole collector, panic handler or ELF identity
claim. Existing dependency windows cover reserve and growth. No new
registration or gate. Next follow the collector's bulk_push call.
