# RE-005 #3912 action-wire cancellation by client ID

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
at base 57094efb164a2a402273a0eea6e79b40a02ce718. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs tested digest
8e2d7c42958e12c06214e2b4b07c59c4f8426ae06ad5f684a704b3499e59142a.
Cargo.lock 5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f.

## Evidence

Change types: non-ui

Proof of change: ELF VA 0x2bcbbf0 subtracts 134. Slot 4 at 0x6095ec
takes tag 138 to 0x2bccb5c and calls 0x25e2180 with body at +8.
0x25e219c reads body+24 for the count and 0x25e223f tests it for
trailing f. Body+8 and +16 supply pointer and length at 0x2278510.
0x22785f9 calls 0x25e2ae0 and 0x227860c advances 20 bytes per item.
0x25e2b6e loads the asset at +16. The client ID starts at +0.

The 0x25e2bf8 call supplies capacity 34, length 16 and zero in r8d.
Its RIP-relative slot 0x64e4d08 resolves via R_X86_64_RELATIVE to
0x2eabb50. The formatter stores 0x7830 little-endian, preserves the
first high nibble even for zero at 0x2eabb84 and uses the same lowercase
table at 0x455d40 for both nibbles. 0x25e2c04 calls 0x25e8bf0.
This explains the fixed d9 22 string header and byte order.

Test results: before.log records base summary and first mismatch.
All 128 previously rejected valid outputs match. Both delayed writers
agree on 64 cases including empty, 15 and 16 entries, 32 envelope
flag combinations, both f states, leading zeros and high bytes. 832
malformed requests rejected. Order-ID packet replay unchanged on this
source. 34 tests passed per profile. make verify passed. catalogue-check
reported stale shared README.md.

Runtime logs: offline.log retains FDE hashes, raw selected disassemblies,
dispatch and digit table bytes, inner bytes and delayed hashes. Text
offsets are VAs minus 4096. tests.log omits checkout prefix.

## Reproduce

From root with versions in offline.log. Both use the static x86 model
via type-only-and-schedule and the account-vault-records probe built
with rustc --edition=2021 -O. For before.log run client cases on base.

    p=research/work-items/RE-005-node115-delayed-action-wire
    for q in "$p/cancel-client-batch" "$p/cancel-order-batch"; do
        python3 -B "$q/compare.py" | diff - "$q/offline.log"
        (cd "$q" && sha256sum -c MANIFEST.sha256)
    done
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Snapshot and u32 bounds and flag checks are adapter policy. Successful
preallocated writers only. No captured execution, compiled-body match,
masks, transitive helper closure or gate proposal. Next trace the
element error edge at 0x2278603 through the parent before f.
