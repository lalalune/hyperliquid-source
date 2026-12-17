# RE-010 #3919 exchange — releasing resting perpetual exposure

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 0f4b3129cce8c1de13fc5fde0e22cce74b847170.

## Reproduce

From root, cached dependencies, tools and source hashes as logged

    q=research/work-items/RE-010-node115-exchange-perp-rest-risk/release-ledger
    bash "$q/check.sh" > work/release.log
    cmp work/release.log "$q/offline.log"
    bash "$q/../funding-reserve/check.sh" | grep -E 'mismatches|test result' > work/regression.log
    cmp work/regression.log "$q/regression.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Use this packet with argument before on the base to reproduce before.log.
The base lacks a release method, so the control leaves the ledger untouched.
Only offline Rust and static interpretation, no captured program execution.

## Evidence

Change types: non-ui

Proof of change: ELF VAs 0x23d029c, 0x58e34ee and 0x58e412e reference
R_X86_64_RELATIVE slot 0x64e5a48. The 0x4487db0 FDE reads position or
default leverage, local oracle and the +0xa8 map, clears argument +0x41
and calls 0x4483bb0. At 0x4483c09 this selects negative lots. The product
and sum checks precede both counter stores. Excess release preserves
existing counters but can leave a newly initialized zero row. After
successful subtraction, add current margin then subtract previous with
saturation. The all-zero test invokes 0x4718140 and an empty zero-aggregate
user passes to 0x4718230. A residual aggregate keeps the user alive.

Runtime logs: offline.log contains FDE hashes, selected raw bytes, mutations,
parent Fixture inputs and ledger outputs (user count, aggregate, asset count,
mark, bid/ask values, bid/ask lots, position bits, leverage, optional log VAs).
The parent fixture adapter discards its status field. Only the release entry
is interpreted for the operation. Allocation, TLS, logging assumptions as
in parent, frees modeled as no-ops. The Rust harness uses current empty
registry defaults and repeats the same inputs in each possible map.

Test results: 42/52 missing effects before, zero differences after for each
owner and each build. Four byte mutations alter results. Includes HIP-3,
both sides, partial, full, insufficient quantity/value, overflow, missing
users and tier fallback. See regression.log for 40 reservations and 23
trading tests each profile. No normalization, compiled identity measurement,
registration or gate. Multiple live assets, corrupt signed inputs, allocator
failures and caller event handling remain open. Next bind the actual book
cancellation size and price to release.
