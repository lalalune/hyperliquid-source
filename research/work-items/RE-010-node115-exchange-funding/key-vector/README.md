# RE-010 #3919 Funding vector collection across a deque wrap

Exchange, Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Reference and source base 2aa21596ce2369c3230e159eb18cbaffdd3251dc.

## Reproduce

From root, cargo +1.95.0. Initial offline cache lacked cc 1.15.0.
Used cargo +1.95.0 fetch --locked --manifest-path
research/work-items/RE-001-node115-alloc-keyset-filter-collect/probe/Cargo.toml.

    p=research/work-items/RE-010-node115-exchange-funding/key-vector
    for i in a b; do
        bash "$p/build.sh" work/i3919/vec-$i
        bash "$p/run.sh" work/i3919/vec-$i >work/i3919/check-$i
        cmp "$p/offline.log" work/i3919/check-$i
    done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: rebuild RE-001-node115-alloc-keyset-filter-collect
(ThinLTO, 12 units, locked, saved objects). Use token selection because
crate symbol hashes changed. Require prior compiler section digests.
At linked ELF VAs follow 0x54b79fb through 0x5346e12, and check the
sibling at 0x5348ed2. The two collectors share code before placement.
Use the previous destination map, with RELATIVE slots selected by
callee in .got for GOTPCREL, direct VAs for PLT32. Write destination
minus field VA minus four. No masks. The emitted predicate symbol
must equal the actual reference at both call sites in each collector.

| FDE start | Compiler equal | Placed equal | Size |
|---|---:|---:|---:|
| 0x543ee50 | 297 | 301 | 301 |
| 0x5b89b80 | 341 | 365 | 365 |
| 0x5b6fa00 | 341 | 365 | 365 |

Runtime logs: offline.log contains tools, inputs, FDEs, bytes, calls,
and static interpreter results (VA, keys, mode, null allocation,
split count, result). No captured execution.

Test results: 15 operand and six endpoint corruptions rejected. For
each collector check 64 cases spanning every split of three synthetic
tag-2 inputs, modes 0 and 2, and success or null on first allocation.
Check pointer order even for repeated values. Empty and fully excluded
inputs yield (capacity 0, pointer 8, length 0). Otherwise request 32
bytes and reach 0x141e264 with (8,32) on null. Reserve modeled by
in-place doubling. Repeated keys test the iterator ABI only.

## Limitations

Controller candidates replace node115-keyset-collect-5b89b80 and
node115-keyset-collect-5b6fa00 as rust-alloc and node115-xcopy-543ee50
as the existing exchange filter using linked hex with no masks.
No additional denominator or gate. The enclosing set in this build
is 278 bytes versus 268 in target. No claim on it, actual source
types, allocator internals or unwinding. Next trace 512/513 retained
references through sort and heap scratch release.

Both builds produced identical logs. Base make verify failed in
verify_packets on ../../../src/exchange/src/perp_trade_limits.rs
(packet file digest mismatch). No shared pins changed.
