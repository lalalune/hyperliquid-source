# RE-008-node115-future-arc-drop-5a5c580

One 144-byte #115 function, 0x5a5c580..0x5a5c610, rebuilt from Rust 1.95.0 source (source/main.rs) and compared
whole-FDE with #115. Relocation-qualified match: every byte outside the 7 relocation fields is equal (121 raw-equal
bytes) and the linked prediction (S + A - P with the #115 destinations) equals the #115 bytes.

## What the function is (observation)

drop_in_place of an async future. The state byte is at +0x58. In state 0 (unresumed) and state 3 (suspended) it
calls 0x5a3a8d0 on the value at +0 and then releases an Arc whose pointer is at +0x20 (lock dec; on zero
Arc::drop_slow through GOT 0x64e74e0, which holds 0x5a8b630). Other states drop nothing. Each state has its own
landing pad that releases the Arc and resumes; a panic in cleanup goes through GOT 0x64df4c0 (panic_in_cleanup).

## Owner

RE-001-node115-function-owners/owners.tsv.gz: proved sysroot:core, rule drop-slot (first slot of a vtable). Registered
as foundation / rust-core like the neighbouring future drop 0x5a5cd10. It was on the consensus-p01 part list by address.

## Method and limits (inference / unknowns)

Layout stand-ins: the value at +0 is dropped by an opaque never-inlined function, and the Arc release is written
out as Arc::drop does it (fetch_sub Release, fence Acquire, external drop_slow). The real future type, the type
at +0 and the Arc payload are not recovered. The relocation destinations are the #115 call targets.
The mutation control (Arc offset 0x20 -> 0x28) makes the body differ.

## Reproduce

python3 research/work-items/RE-008-node115-future-arc-drop-5a5c580/verify.py

offline.log holds the output of that command.
