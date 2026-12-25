# RE-005 #3912 action-wire — validator set update envelope widths

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 6670d3d45ec602add82c776f12ab49f3c804f210. Independent MIT implementation
in src/node115-signed-action-four-field/src/delayed.rs with tested SHA-256
50939402bffbcb68434f619f8d3c159a9d2391a5ea18161926d352c606ee7e22.

## Evidence

Change types: non-ui

Proof of change: the two native tags have different minimum snapshot
lengths. At ELF VA 0x609654 slot 30 (0xa4 minus 134) leads to 0x2bcd857
and calls 0x29acf90. Slot 46 (0xb4 minus 134) at 0x609694 leads to
0x2bce15a and calls 0x29ad750. Both advance by eight. Calls at 0x29ad07a
and 0x29ad832 join at 0x23cbaa0, which writes profiles through 0x220b550
then reads epoch at +24. The null root branch at 0x220b57d skips loading
the tree count, yielding an empty array. The adapter additionally requires
a consistent zero count. The finalized vote ends after this two-field set
(40 record bytes including tag). Only 0xa4 advances 32 at 0x29ad085
and calls 0x2dd30f0 with a signature at record offset 40. Two little-endian
U256s serialized as minimal hex plus a final byte require 105 bytes total.

Runtime logs: offline.log includes FDE limits, raw code and literals,
inner outputs and envelope hashes. Text file offsets are VA minus 4096.
Static replay follows both delayed writers (calls at 0x27559fb and
0x2755d56) and checks equality and inner inclusion. Synthetic records
vary five flags, epoch widths, leading zeroes and high bits. Only rebuilt
Rust runs. No signing, key material or captured execution.

Test results: before.log retains the original summary and first mismatch.
Both tags together improved from 0/128 to 128/128 valid direct and delayed
outputs. All 448 controls rejected, covering one-byte truncation, high tag
byte, unsupported root and inconsistent count. These test adapter policy
only. Two independent optimized probe builds gave identical logs.
tests.log records 76 passing tests per profile with checkout path redacted.
The assignment-wide make verify passed. make catalogue-check reported
stale research/catalogue/byte-coverage.json during the coordinator sync.
No shared catalogue changed in this increment.

## Reproduce

From repository root with the unchanged crate lockfile and versions in
offline.log. The existing type-only-and-schedule driver uses the static
interpreter, wei-record-dispatch/check.py and account-vault-records/probe.rs
(rustc --edition=2021 -O). For before.log use base Rust sources with
the same compare.py and extract the writer summary and AssertionError.

    p=research/work-items/RE-005-node115-delayed-action-wire/validator-set-empty-profiles
    python3 "$p/compare.py" >work/set-repeat.log
    cmp "$p/offline.log" work/set-repeat.log
    s=src/node115-signed-action-four-field
    cargo test --manifest-path "$s/Cargo.toml" --offline --locked
    cargo test --manifest-path "$s/Cargo.toml" --offline --locked --release
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Limits

Only null-root success semantics. No allocation failure, compiled identity,
helper relocation, vtable or whole-ELF claim. No masks, registration or
gate requested. Next verify nonempty tree iteration and element formatting
at the calls from 0x220b550 before accepting populated snapshots.
