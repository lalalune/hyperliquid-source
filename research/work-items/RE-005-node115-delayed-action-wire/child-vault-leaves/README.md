# RE-005 #3912 action-wire child vault leaf sets

Node #115 Linux x86-64 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301

## Evidence

Change types: non-ui

Proof of change: native tag 147 selects slot 13 at 0x609610. The
0x2bcd618 arm skips eight bytes and passes NetChildVaultPositionsAction
at 0x60c500 as the emitted value, despite the shorter variant name.
0x2768e70..0x27690c4 calls 0x2236530 for childVaultAddresses then
0x2270e30 for assets at body+24. Both use a nullable root and read
total length at descriptor+16 only if present. The inferred tree leaf
layouts follow from 0x2387b20 and 0x23885b0. Keys start at +8, advance
20 or 4 bytes and stop at the u16 count at +230 or +54. The first
writer requests 42 characters for 20 bytes via [0x64e4d08]. The second
zero-extends each dword into 0x25e9f10. Model traces support prefixed
lowercase address strings and compact unsigned integers.

Test results: base rejected every valid case. Seven fixtures across
32 flag combinations now match 224 direct and 224 delayed outputs
with paired 0x2755900 and 0x2755c50 agreement. 3264 adapter rejections
cover truncation, pointer bounds, tag, height and count corruption.
39 tests passed per profile. Nonzero heights are outside this increment.
Next trace parent ascent and right subtree descent for both key widths.

## Reproduce

At repository root on Linux x86-64 with versions printed in offline.log.
The existing account-vault-records probe builds with rustc --edition=2021 -O.
For before.log run this packet's comparison with base Rust and retain
the matches line before the expected assertion failure.

    q=research/work-items/RE-005-node115-delayed-action-wire/child-vault-leaves
    python3 -B "$q/compare.py" | diff - "$q/offline.log"
    (cd "$q" && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Base c569c9eb8478867b172d777e356c2690c2e3d431. Independent Rust and lockfile tested

    7e849ec3c9c42530b60730bc9652663430c122b0d98bd0145d8ab9945e7f0cff  src/node115-signed-action-four-field/src/delayed.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

Runtime logs: tests.log and offline.log including ELF VAs, FDE hashes,
helper bytes, synthetic fixtures and delayed output digests. Text offsets
are VAs minus 4096. Static instruction model only, no captured execution.
Adapter validation does not predict malformed native behavior. No compiled
window, relocation comparison, masks, transitive helper closure or gate request.
