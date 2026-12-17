# RE-010 #3920 RegisterAsset names and complete validator placement

Component dex-registry, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working base d66b6f4f2f991f2936d8cc2f453f779aca472544.

## Evidence

Change types: non-ui

Runtime logs: [offline.log](offline.log). From repository root on Linux
x86-64 run
`bash research/work-items/RE-010-node115-dex-disable-precedence/creation-names/replay.sh`.
Static only. Tool versions, FDEs, selected raw instructions, decoded
strings and relocations in log. Locked offline Cargo release defaults
with rustc 1.95.0, two fresh output directories. Cargo.lock unchanged.

Proof of change: The [collateral continuation](../creation-collateral/README.md)
enters 0x446a21c. ELF VA 0x446a224 uses slot 0x64e5fe8 to call
0x446ab10, also seen in the RE-010 venue handler. Return bytes 0..2
feed 0x446a860, selecting 0xf0 text via lengths 0x7d35d0 and signed
offsets 0x7d35e8. Byte 3 reaches the full-name check. Adding -51
modulo 2^64 and comparing unsigned above -51 admits 1..50 bytes,
excluding zero even though the format at 0x436b93 only mentions
the maximum. The earlier >100 check still precedes collateral.

0x446a3b2 via 0x64e7d18 reaches 0x446a8e0. The four-byte spot
literal, live lookup 0x446af70 returning 0x1a2, 0x37c1a00 equality
on stride 0x68 (+0x20 pointer and +0x28 length) and stride 0x38
(+8 and +16) each reject. Rust models both additional collections
as logical slices. Their identities and physical storage are open.
Existing routes bypass creation. Success ends at 0x446a3fc.

## Comparison

Controller candidate [body.json](body.json) covers only
check_dex_short_name, full FDE [0x446ab10,0x446ad57). Initial release
experiments with inlined string search and byte iteration gave 0xba6
bytes, then a separate search with byte iteration and inclusive range
gave 0x236. Both missed extent. Scalar iteration and explicit length
checks produce 0x247. place.py reads the compiler ELF section, RELA
and symbols directly from both rlibs. Compiler outputs match each
other. Raw comparison has 112 differing bytes, 471 equal. Applying
S+A-P to 14 PC32 literals checked against rodata and 14 PLT32 calls
to the observed substring helper gives 583/583 equal without masks.
Moving hl by one changes one byte, moving the helper by one changes
14. This is a placement conditional on 0x43cd5b0, whose implementation
is not claimed. No other function, allocator or whole ELF comparison.

Test results: Base lacks check_registration_metadata. Eight tests pass
per profile. Static differential matches all 475255 lowercase strings
of byte lengths zero through four and 140 caller fixtures (including
mixed case, UTF-8, NUL, collision and simultaneous failure cases).
Outputs 0..3 are validator codes, 4..6 denote full length, duplicate
and early >100. Character counting, reversed precedence and equality
instead of substring alter 21, 14 and 2618 cases. Collateral replay
still matches all 15360 cases. No gate change. Next trace paired
row construction and storage after 0x446a3fc.
