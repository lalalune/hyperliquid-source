# RE-005 #3912 action-wire — spotUser in DelayedAction

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base 80233594078b5fbfd91e3ccbe7425aaa22af7043. Independent MIT Rust in
src/node115-signed-action-four-field/src/delayed.rs, tested file SHA-256
417ed67af06ecff5c261c6b19b9840282098fe8711e71f363751a29a5998e634.

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x60964c holds df475c02, slot 28 (0xa2 minus
134) relative to 0x6095dc. At 0x2bcde14 the dispatch arm loads a dword
at +8, then calls 0x2bdced0. That helper saves esi at 0x2bdcedd and
stores only bpl at 0x2bdcfb3. Thus the adapter needs nine meaningful
bytes including the tag. Real target records in the static replay are
padded with a5, never truncated. The variant name at 0x60cb22 is 17
bytes and the key at 0x60cb1c is six. The variant writer stores 82
unconditionally at 0x26125d3 on the available-capacity path. In array
mode the nested value becomes 91 followed by c2 or c3. In map mode it
becomes 81 followed by the optOut key and boolean.

Runtime logs: offline.log includes FDE extents, raw instructions, synthetic
inner bytes and envelope hashes. Text file offsets equal VA minus 4096.
The existing static interpreter follows both delayed callers (calls at
0x27559fb and 0x2755d56) and checks their equality and inner inclusion.
The harness varies five flags and both boolean values. It runs only
reconstructed Rust, with no captured execution or signing.

Test results: before.log retains the base summary and first mismatch.
Valid outputs improved from 0/128 to 128/128 over 64 direct and 64
delayed cases. All 448 adapter controls rejected (missing byte, high
tag byte, optOut 2 or 255). These are safe input restrictions, with
no claim about target behavior on invalid Rust records. Two optimized
probe builds produced identical logs. tests.log records 76 passing
tests in each profile with checkout path redacted.

## Reproduce

From repository root, with the crate lockfile unchanged and versions
in offline.log, run the following. The sibling type-only-and-schedule
driver uses wei-record-dispatch/check.py and account-vault-records/probe.rs
with rustc --edition=2021 -O. To reproduce before.log use the same driver
with base Rust sources and retain the writer summary and AssertionError.

    p=research/work-items/RE-005-node115-delayed-action-wire/spot-user-dusting
    python3 "$p/compare.py" >work/spot-repeat.log
    cmp "$p/offline.log" work/spot-repeat.log
    s=src/node115-signed-action-four-field
    cargo test --manifest-path "$s/Cargo.toml" --offline --locked
    cargo test --manifest-path "$s/Cargo.toml" --offline --locked --release
    (cd "$p" && sha256sum -c MANIFEST.sha256)

## Limits

Success-path semantics only. Allocation errors, compiled identity,
relocations, vtables and whole-ELF equivalence remain open. No masks,
registration or gate request. Next trace validatorSet profile lengths
through 0x23cbaa0 for slots 30 and 46.
