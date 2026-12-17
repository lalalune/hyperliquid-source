# RE-005 #3912 action-wire transfer amount and direction

## Evidence

Change types: non-ui

Proof of change: both native tags previously returned None. The delayed
writers call 0x2bcbbf0 and 0x2bce570. Inline slot 59 at 0x6096c8
passes the body after the 8-byte tag to 0x2410a50. It reads a qword
at +0 and byte at +8 for ntl and toPerp. Slot 82 at 0x609724 calls
0x2918c90. Loads at 0x2918d66 and 0x2918d6a take the dex pointer and
length from body+8 and +16. The ntl and isDeposit loads at 0x2918dc6
and 0x2918de2 use +24 and +32. Both call 0x25e9f10 and preserve
unsigned values through u64::MAX. Initialized extents including tag
are 17 and 41 bytes. No inference of total struct size.

Test results: 42 tests per profile. The frozen inner outputs for all
eight parent records agree with the oracle. For each tag the comparison
crosses ten numeric cases, two directions and 32 envelope settings,
checking direct prefixed bytes and both delayed caller models.
Matches increased from 0 to 2560. All 13568 controls rejected,
including missing direction, invalid Boolean, high tag corruption
and inaccessible or overflowing DEX spans. String lengths include
31/32 and 255/256. Next resolve the fee width and builder offset of
SystemApproveBuilderFeeAction independently of user approval.

## Reproduce

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base c6307a203496e85e0a7375c43e0ee44ba73c2592. Independent MIT Rust, unchanged lockfile.

    9863c29bf6789f25b9d9ca638e8516ab1924b7b2c05b538722497c2c9ccbfe22  src/node115-signed-action-four-field/src/string_record.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

From repository root, versions in offline.log. Baseline before.log retains
the summary and first failed assertion using this comparison with base Rust.

    q=research/work-items/RE-005-node115-delayed-action-wire/transfer-ntl-direction
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: tests.log and offline.log. The latter includes FDE boundaries,
raw helper instructions (text file offsets are VAs minus 4096), dispatch
entries, frozen records, wire bytes and output digests. Sibling
type-only-and-schedule supplies the static instruction model comparison
and account-vault-records supplies the rustc --edition=2021 -O probe.
Synthetic preallocated success paths only. Invalid records test adapter
policy. No captured execution, allocator or error path equivalence,
compiled byte comparison, masks, relocation closure or gate request.
