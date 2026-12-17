# RE-010 #3919 exchange reservation on the existing funding user

Linux x86-64 #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base 0ef4c7c8e91b0256a488343ea27140a2789c494d.

## Reproduce

At repository root with cached dependencies and the logged versions

    q=research/work-items/RE-010-node115-exchange-perp-rest-risk/funding-reserve
    bash "$q/check.sh" > work/reservation.log
    cmp work/reservation.log "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Pass before to this packet at base for before.log. Only static interpretation
and offline Rust run. The trade-limits harness uses modern empty registry
defaults and seeds funding alone. Count both maps to detect shadow users.

## Evidence

Change types: non-ui

Proof of change: At ELF VA 0x44875a0 the replay follows the limit call
at 0x4487623 into 0x447fe90 and, on acceptance, the direct call at
0x4487834 into 0x4483bb0 with the same +0xa8 index. The latter adds
new margin at 0x44840f8 before subtracting old at 0x4484101. In the first
case the bid grows from 25 to 26 lots. The existing ask survives and
aggregate becomes 300000 + 180000 - 88000 = 392000. Previously the
Rust caller created a second user with aggregate zero. perp_rest_risk.rs
now reuses a funding-only user even if it has no row for this asset.
New users still enter margin and existing margin users take precedence.

Runtime logs: before.log and offline.log include source hashes, toolchain,
FDEs, bytes, edges, inputs in trade-limits Fixture order and outputs in
combined order (status, users, aggregate, asset count, mark, bid and ask
values, bid and ask lots, size bits, leverage). Test times and trailing
spaces removed. The parent heap, helper and allocator assumptions apply.

Test results: Each build corrects 11/40 mismatches to zero across 15
acceptances, 12 reason-4 and 13 reason-3 rejections. Includes both sides,
empty maps, missing assets and privileged saturation. Four mutations
changed status or ledger. All 23 trading tests pass per profile.
Conflicting duplicates, allocator failure, book continuation, compiled
identity and full exchange gates remain open. No masks or registration.
Next trace an accepted order through the book and subsequent margin release.
