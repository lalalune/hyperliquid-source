# RE-012 #3911 | Who consumes a deferred timer wake?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9b94f890c262a3090857d99f65aca53ab00ae2d5. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/registrar.rs. Lock unchanged.

## Reproduce

Run bash research/work-items/RE-012-node115-owned-frame-send/registrar/run.sh
from root with Rust 1.95.0, GNU binutils and Python with Capstone. Versions,
hashes and offline outputs in tests.log, replay.log and static.log. No
captured execution. before.log uses cargo +1.95.0 test --offline --locked
--manifest-path src/node115-owned-frame-send/Cargo.toml --test registrar
with new tests on base. make verify and catalogue-check passed on base.

## Evidence

ELF text VA minus 4096. At 0x5cf2e90 the poll passes timer +64 through
relative slot 0x64e0518 to FDE 0x5ce91b0..0x5ce94b1. Thus interlock +16
is timer +80, also entry +48 for fire. Initial CAS 0 to 1 admits clone
(vtable +0). State 2 takes +16 and pause. Other contenders return.
Successful release drops the displaced handle (+24). Fire ORs 2 at
0x5ceaab3. Failed release clears the slot and exchanges zero before
calling +8 first on old then on new. Clone unwind at 0x5ce9451 retries
release and on contention rejoins 0x5ce9235 with no new handle, before
resuming unwind. Landing pad attribution inferred from register use and
control flow. Full instruction bytes and raw compiler relocations retained.

## Results and limits

The prior fire snapshot left the deferred bit outstanding. Now a second
thread attempts registration and optionally fires inside clone. regrow
records initial state, old presence, fire/clone-fault bits, unwind, final
interlock, saved identity, deadline and event digits (1 clone, 2 old wake,
3 new wake, 4 reference wake, 5 drop). Both profiles pass 44 tests each,
strict Clippy, allocator probes and earlier projections. 64/64 traces
agree with decoded branches. Seven corruptions reduce agreement.

Mutex transitions stand in for CAS. No memory-order, scheduler, concrete
vtable, double panic or allocation equivalence. Two overflow-checked
release builds agree (compiler.hex), 1494 bytes versus 769. No masks
or aligned claim. Existing dependency node115-tokio-builder-5ce91b0.
No registration or gate. Next join registration to the post-call sentinel
and error byte on the chunk poll.
