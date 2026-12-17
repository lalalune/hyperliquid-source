# RE-005 #3912 action-wire spot send and frozen user

## Evidence

Change types: non-ui

Proof of change: slots 57 and 58 subtract the action base 134 and
pass the body at +8. For SystemSpotSendAction, 0x290b6b0 takes the
address from body+16 before 0x290b788 and 0x290b7ea read token and
wei from +0 and +8. For deployerSendToEvmForFrozenUser, 0x291c230
takes body+8 and 0x291c303 reads only token at +0. Both emit a
42-byte hex address. Required initialized lengths are 44 and 36
including the discriminant. The same Rust branch serves direct
and delayed callers.

Test results: 0 to 1280 matching outputs across 640 cases, 1920
rejections for truncation and high tag corruption. All eight retained
inner records match the static oracle. Each case compares both delayed
writer paths across container, human, frontend, expiry and broadcaster
flags. 41 Rust tests passed per profile. Next check the ntl widths
and Boolean positions of the two transfer variants.

## Reproduce

Linux x86-64 node #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 65db58fc8363a781c9ef765485d32f37a2303f19. Independent MIT Rust, unchanged lockfile.

    fa87efca37dc16b7ee058714ad56805836b0faf3deb2b9e385a0e9d60381b1da  src/node115-signed-action-four-field/src/delayed.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

From repository root, versions in offline.log. Baseline before.log retains
the summary and first failed assertion using this comparison with base Rust.

    q=research/work-items/RE-005-node115-delayed-action-wire/spot-frozen-address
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
