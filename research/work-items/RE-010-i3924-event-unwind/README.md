# RE-010 · Event cleanup on the exceptional exit

Action dispatch #3924, rust-core cleanup model. Linux x86-64 hl-node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference checkout 8dae3243fb9bc087b30fed353a70fd53b1c15439.
All addresses are ELF virtual addresses.

Does the exceptional path in 0x51fb310 release the same vector and event
as the ordinary path? The [existing event packet](../RE-010-node115-vote-event-handlers/README.md)
provides the 176-byte event model and the previously registered 0x51c1890.

## Evidence

The LSDA at 0x396de8 has a ULEB128 call-site entry 99 01 0b f5 02 00.
It covers caller offsets [153,164), including the call at 0x51fb3ae,
and selects offset 373 (0x51fb485) for cleanup. The landing pad saves
RAX, passes RSP+16 to 0x51b6c20 at 0x51fb48d, then reaches 0x63f0a50.

The ordinary branch reads capacity at RSP+16 and pointer at RSP+24.
Its shift and LEA scale by 20 before the call at 0x51fb38b. The call
at 0x51fb394 passes the event address RSP+40 held in R12. The cleanup
wrapper likewise releases the vector for nonzero capacity and adds 24
to the object address before jumping to the event destructor.

Only the 48-byte wrapper is new. [Records](records.json) preserve 42/48
raw matches and 40/40 outside GOTPCREL at +31 and PLT32 at +44, both
width four and addend -4. Destinations are slot 0x64df4a0 (RELATIVE
to 0x635de30) and 0x51c1890. Individual byte mutations fail comparison
or destination checks.

The rebuilt 363-byte event destructor matches outside its table field
and eight allocator references. The [replay](offline.log) compares
24 object relocation addends minus cell offsets with signed table
displacements at 0x91d8dc. All six distinct case targets start on
instruction boundaries. This checks the layout without identifying
the actual event tag or the user data. Next trace which tags can
reach the protected call. No caller or child credit.

## Reproduction

From repository root with pinned node and FDE index, Rust 1.95.0 for
x86_64-unknown-linux-gnu and Capstone 5.0.7, run

    python3 research/work-items/RE-010-i3924-event-unwind/verify.py
    PYTHONPATH=tests python3 -m unittest test_event_unwind_115
    python3 tools/byte_window_overlaps.py
    make catalogue-check

The verifier pins events.rs by digest and compiles the probe with O3,
overflow checks, ThinLTO and one codegen unit. This probe consumes the
entry once and assumes non-unwinding element drops. Static comparison
only. No captured code is executed.
