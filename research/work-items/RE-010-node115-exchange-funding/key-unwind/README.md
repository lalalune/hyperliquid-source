# RE-010 #3919 Funding vector ownership across unwinding

Exchange, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Reference and working base 99d5d4afb6ac0b02be20a0b7bdf9c6a6521f8402.

## Reproduce

From the repository root on Linux x86-64

    p=research/work-items/RE-010-node115-exchange-funding/key-unwind
    bash "$p/run.sh" > work/3919-pads
    cmp "$p/offline.log" work/3919-pads
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: key-scratch stopped at allocation error or traced
normal returns. Here decode the linked .eh_frame_hdr search rows,
zPLR FDEs and cleanup-only LSDA call ranges in ELF VA coordinates.
Follow the nested sort calls from the two key-scratch entries.
The drift call at 0x4f3a488 selects 0x4f3a4c7, then the caller
site 0x5346ead selects 0x5346eb8 or 0x22c08a7 selects 0x22c08b2.
The small sort calls 0x5346e9b and 0x22c0885 have no landing pad.
The inlined collector uses a different pad 0x22c08bc for predicate
and growth calls after allocation. The separate 0x5b89b80 vector
uses 0x5b89cc8 there. Neither first predicate owns storage.

Runtime logs: offline.log contains complete selected table bytes,
FDE bounds and hashes, pad tails, sites, releases and mutants.
Trace the existing key-vector split input ABI up to each protected
call. Inject a synthetic exception pointer in RAX and require the
same pointer in RDI at the resume PLT entry. Restore the outer
pre-call register snapshot between pads. Model initial allocation,
doubling in place and sized release as in key-scratch. No node execution.

Test results: two identical offline runs. All 12 cases passed.
Interrupt the first post-allocation predicate or first reserve and
release 32 bytes. Interrupt drift at 63/512 keys and release only
the vector. At 513/514 release 4104/4112 scratch bytes before the
8192-byte vector. Six mutation trials across five instruction fields
detect wrong threshold or release size. Base make doctor reported
analysis ready. Base make verify failed on the existing
../../../src/exchange/src/perp_trade_limits.rs packet digest.

## Limits

Conditional cleanup behavior only. No assertion that a call throws,
that unwinder register restoration works, or that modeled allocation
matches a live allocator. No compiled comparison, masks, new window
or gate. Next compare emitted Rust LSDA and frame instructions.
