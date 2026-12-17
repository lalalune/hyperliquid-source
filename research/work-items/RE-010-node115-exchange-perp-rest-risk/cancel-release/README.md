# RE-010 #3919 exchange — which quantity leaves margin on cancellation?

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 442f5a50313c908a08a8207d7f637e507fab216c.

## Reproduce

From root, offline cached dependencies, versions as logged

    r=research/work-items/RE-010-node115-exchange-perp-rest-risk/cancel-release
    bash "$r/check.sh" > work/cycle.log
    cmp work/cycle.log "$r/offline.log"
    bash "$r/../release-ledger/check.sh" | grep mismatches
    bash "$r/../funding-reserve/check.sh" | grep -E 'mismatches|test result'
    (cd "$r" && sha256sum -c MANIFEST.sha256)

Use this packet with argument before at base for before.log. The baseline
calls the existing book cancellation without a ledger continuation.

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x23ee00b passes live and requested sizes to
reservation. At 0x23ee1e8 and 0x23ee1f8 those same inputs become +0xe0
and +0xe8 in the 0x110-byte record passed to 0x23cd2d0. The book owner
check at 0x23ce4ea compares 20 bytes. After the copy from slot+8 to
rsp+0x98, 0x23cfae0 subtracts rsp+0x170 (live) from book total. The
second copy to rsp+0x558 puts requested at rsp+0x638. At 0x23cfea8
R14 saves it across intervening calls and 0x23d0299 passes it in R9.
The limit travels from +0xb0 via rsp+0x570+0x90 to rsp+0x2b0 and R8.
The Rust method joins Books::cancel_order to release_perp_rest using
orig_sz. Missing risk data after unlink returns a distinct error.

Runtime logs: offline.log includes raw bytes, FDE hashes, parent Fixture
inputs plus filled lots, and outputs in release-ledger order prefixed by
book total. reference.py statically interprets selected straight-line
caller slices and the two ledger entries on one heap. It models copies,
valid book/owner, side, clearinghouse selection, successful insertion and
a partial fill by updating live size and total. It assumes intervening
helpers preserve those fields. Parent allocator, capacity stub, logging
and release-ledger free assumptions apply. Rust uses the real book with
an unbounded test oracle and fixed funding position. No captured execution.

Test results: 48/48 differences before and zero after for each profile and
map. Both sides, two DEXs, three ledger states and fills of 0, 1, 12, 24
out of 25. Substituting live lots after 12 filled changes the last case
from 392000 to 449600. Side and limit mutations also diverge. Rust checks
wrong owner, missing and duplicate cancellations. See regression.log for
52 releases, 40 reservations and trading tests. No byte comparison, masks,
registration or gate. Scope excludes linked orders, event delivery, other
account counters, full matching and fill settlement. Next trace how a
clamped entry with unequal sizes reaches the slab, since as_book_request
carries only live lots.
