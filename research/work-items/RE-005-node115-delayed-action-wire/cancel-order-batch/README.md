# RE-005 #3912 action-wire cancellation by order ID

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 0e649fecf0acfbcfde03670cf389043739f64f37. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs tested digest
65c50dcb7f9055b10a4a48381cb03fb97b93c03ac597bde6c71620b1d3201dcc.
Cargo.lock 5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f.

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x2bcbbf0 subtracts 134. Slot 3 at 0x6095e8
takes tag 137 to 0x2bcd049, advances eight and calls 0x25e5dd0.
At 0x25e5dec the byte at body+24 determines the field count and
0x25e5e8f skips f for zero. The sequence at 0x2271a40 reads body+8
and +16 for pointer and count. After 0x25e7c10 selects array width,
0x2271b69 calls the element writer and 0x2271b7c advances 16.
0x25e530e loads the u32 asset at +8 before 0x25e5361 loads the
u64 order at +0. The last four bytes do not enter the wire.

Test results: before.log retains the base summary and first mismatch.
128 valid requests previously rejected now match. Both delayed writers
agree for 64 cases spanning 32 envelope flag combinations and both f
states. All 832 adapter controls rejected including short vectors,
pointer overflow, oversized counts and bad tags. Both profiles pass 33.
make doctor and verify passed on base. catalogue-check failed on stale
shared README.md.

Runtime logs: offline.log records full selected FDE disassemblies,
caller hashes, dispatch bytes, inner bytes and outer hashes. Text file
offsets are VA minus 4096. tests.log removes checkout prefix.

## Reproduce

From root using versions in offline.log and the existing static x86
model via type-only-and-schedule and account-vault-records probe
(rustc --edition=2021 -O). For before.log use the base implementation.

    q=research/work-items/RE-005-node115-delayed-action-wire/cancel-order-batch
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$q" && sha256sum -c MANIFEST.sha256)

Preallocated success paths only. Snapshot bounds, u32 limit, full
stride availability and boolean validation are adapter policy. The
65535/65536 boundary has a Rust marker test only. No captured execution,
compiled match, masks, helper closure or gate proposal. Next compare
the adjacent client ID vector and its different stride.
