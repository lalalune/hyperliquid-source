# RE-010 #3914 — nonce resize count and commit

Linux x86-64 l1-shared, node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 500d1ed16411006a254354351ff344206266c89a. Static observation and
conditional state comparison. Changes confined to this packet.

## Reproduce

From root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7 and rustc
1.95.0 (59807616e). Uses the same locked offline nonce_lookup Rust
probe, ThinLTO, overflow checks, four codegen units, linker relocations
and vendor remaps as lookup-find/replay.py. No captured execution.

    d=research/work-items/RE-010-node115-nonce-map-identity/insert-edges/rehash-guards/finish
    python3 -B "$d/finish.py" >work/finish.log && diff -u "$d/offline.log" work/finish.log

## Evidence

Change types: non-ui
Test results: edges.pair with inspect on both retained work/l1dec25 builds gave identical reports. The previous relocate and transfer reports replayed byte for byte. Each build and target passed 196 capacity/count pairs including 91 underflows. Rejected 17 probe and 20 target instruction changes (memory displacement, inverted branch or NOP substitution).
Proof of change: The previous transfer comparison ended at 0x3ee14a9. Follow the zero branch from 0x3ee136b and the nonempty fallthrough through the four committed table words and displaced guard words, or to the checked failure. Compare with probe branch 0x2f5ef and join 0x2f73a. All addresses are linked ELF VAs.
Runtime logs: offline.log includes the nonce insert edge, full reserve hashes, visited instruction bytes, synthetic examples, Rust location, panic and disposal destinations.

## Implementation and comparison

The probe subtracts the saved count from capacity then branches on
borrow. The target compares unsigned before subtracting on the nonempty
path. On zero it clears eax and joins at 0x3ee14ee. The overflow calls
0x2f8ca and 0x3ee14be resolve through separate GOT slots to subtraction
panic helpers with the same hashbrown raw/mod.rs location (2794,9).
No table word is written in these final blocks before the failure.

Interpret decoded qword and vector loads/stores using distinct symbolic
pointers and concrete u64 operands. On success the table receives new
control, new mask, capacity minus count and count. Probe vector moves
save the entire old tail, while target scalar stores reuse the loaded
count. Both preserve all four old words at rsp+48 before prepare_resize
guard disposal, then select 0x8000000000000001 on normal return.
The prior allocation packet supplies capacity at probe rsp+80 and
target rsp+8. The transfer loop is skipped in this model, assuming it
terminates with stable metadata, separate storage and preserved mask
and pointer. Underflow and extreme values are arithmetic controls,
without asserting reachable table configurations.

## Results and limitations

One unequal reserve pair (1954 and 1953 bytes), no masks or new
registration. No allocator, panic implementation, full function or
component identity claim. Next determine which calls protect the new
allocation on unwind by comparing the two exception tables.
