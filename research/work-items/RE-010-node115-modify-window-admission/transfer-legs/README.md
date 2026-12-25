# RE-010 #3919 Exchange movement after the account gate

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base and reference d1dbdcd9904fe9ed9bf99d8c71de1db9e3d275c4.
src/node115-modify-window-admission/transfer.rs tested SHA-256
5d1778c48cdd5ccf286b5a6cd141b1d9f9dd8602bc2a646c14b137813dfbcf95.
Original ELF VAs throughout.

## Reproduce

Run from repository root with Rust 1.95.0, binutils 2.42, Python 3.12.3,
Capstone 5.0.7. Only local Rust probes execute. Neither the capture nor
the comparison ELF with absolute external symbols is run.

    p=research/work-items/RE-010-node115-modify-window-admission/transfer-legs
    cargo test --locked --offline --manifest-path src/node115-modify-window-admission/Cargo.toml
    bash "$p/run.sh" >work/legrepeat.log
    cmp "$p/offline.log" work/legrepeat.log
    bash "${p%/*}/transfer-account/run.sh" >work/acctafter
    cmp "${p%/*}/transfer-account/offline.log" work/acctafter
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Evidence

Change types: non-ui

Proof of change: the earlier account gate stopped before amount calculation.
move_selected_amount now accepts the normal return of 0x5588940, applies
the optional unsigned cap and models row reads, both ledger calls and
conditional restoration. This covers only 0x55806e0, reached at 0x559195a,
0x5591a42 and 0x5591b05 in the preceding transfer-account packet.

Runtime logs: offline.log includes FDE hashes, [0x55808b2,0x5580cab)
instructions, both error templates, relocation records and full restoration
body [0x54e11c0,0x54e1256). The cap at frame +0x1c0/+0x1c8 is selected
by bit zero of BL. Zero amount short-circuits both legs. For canonical
optional endpoints the present index must be below state+0x1340. Rows
start at the pointer at +0x1338, stride 0x510. After 0x44e0810 each
row's +0x58 qword must match the token. Either mismatch takes 0x5580a43
and builds the 14-byte token mismatch error, bypassing restoration.

Both 0x5580982 and 0x5580a08 call 0x54e03e0 with account in RCX and
amount in R9. R8 selects 1 then 0. The direction names follow the
format templates at 0x432bcb and 0x438c95. Only the second non-0x1a2
result reaches 0x5580bc1. This calls 0x54e11c0 with the original source,
even if absent. The helper checks the full tag for one, applies direction
zero to that index and drops a secondary error locally via 0x5630000.
The outer function formats the saved destination failure, returns 0x17d
and drops the saved error. This establishes a restoration attempt only.
The data slots 0x64e28a0 and 0x64df6e8 resolve to 0x46ef710 and 0x141e3a0.

## Implementation and comparison

Test results: eight crate tests passed. Prior account replay unchanged.
The projected Rust trace agrees with a manual reduction of the decoded
branches for 2,304 cases including 20 restoration calls. Fixtures cross
zero and maximum amounts, cap tags 0 to 3, absent, out-of-range, high-word
token mismatch and matching endpoints with all eight helper status masks.
Inverting the restoration presence predicate changes 60 traces.

The independent restore.rs models the observed return storage as 112
bytes aligned to 16, with unknown payload. Two static relocation model
object builds and repeated logs agree. Unlinked equality is 143/150.
The two R_X86_64_PLT32 fields at +0x21 and +0x8a explain every difference
(142/142 outside). GNU ld binds apply and dispose from independent outer
calls at 0x5580982 and 0x5580c37. Linked equality is 150/150 without
masks. Moving apply by one produces 149/150. The exact linked body hash
is d42b68c14ecc974bdca948b12f1fa5fa785aba19653711928b67f863a95d10d8.
This adds caller and referent evidence to node115-re004-ignchk-54e11c0.
No duplicate registration or new coverage requested.

## Limits

The trace projects status and call order. It excludes error allocation,
formatting, unwinding, the row guard's internal effects, and the actual
balance changes inside apply. Bounds is a control exit, not a returned
native error. Noncanonical endpoint tags are excluded. The externs are
ABI hypotheses, with no claim of concrete Rust types, dependency builds,
whole caller identity or full gate. Next trace the amount producer
0x5588940 and distinguish its zero returns from account gating.
