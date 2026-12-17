# Native authorizeAqav2Role token and selector

## Evidence

Change types: non-ui

Proof of change: slot 84 at 0x60972c reaches 0x2bcbc89 and calls
0x29acc40 with the body past the tag. At 0x29acd17 the first
qword feeds 0x25e9f10. At 0x29acd36 the byte at body+8 selects
the role. The comparison at 0x29acd7d sends one through the
eight-byte treasury literal at 0x29acdaf. Zero takes the nine-byte
technical path at 0x29ace0e and 0x29ace1c. Infer two valid roles,
requiring 17 readable bytes including tag. Reject other selectors
in the adapter even though the native writer branches on equality.

Test results: 46 tests per profile. Ten unsigned token boundaries,
two roles and 32 envelope settings increased direct and delayed
matches from 0 to 1280. All 4480 truncation, high-tag and selector
controls rejected. The priority-bid-gas packet also replayed unchanged.
Next trace slot 88 nested activate and alternative payloads.

## Reproduce

RE-005 #3912 action-wire, Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base e4cdea60bc864e1d90b52caccf535fb089033edd. Independent MIT Rust. Source after change and lockfile

    e310f5370bdf9dccbbdde783d5b47c634b4a7de012845bdf90259983b1bc2d0a  src/node115-signed-action-four-field/src/string_record.rs
    5f02e78576ea7124bd2cf2c83d413a8745b78fd00935dfe1d1f774ebb0a10f7f  src/node115-signed-action-four-field/Cargo.lock

From checkout root using versions in offline.log, run

    python3 -B research/work-items/RE-005-node115-delayed-action-wire/aqav2-token-role/compare.py | diff - research/work-items/RE-005-node115-delayed-action-wire/aqav2-token-role/offline.log
    (cd research/work-items/RE-005-node115-delayed-action-wire/aqav2-token-role && sha256sum -c MANIFEST.sha256)
    for opt in '' --release; do cargo test --offline --locked --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done

Runtime logs: tests.log (checkout prefix removed) and offline.log.
Run the comparison with base Rust for before.log (summary and first mismatch).
Sibling type-only-and-schedule drives the static target model and
account-vault-records probe (rustc --edition=2021 -O). ELF text VAs
minus 4096 give file offsets. Log includes FDE hashes, arm and helper
bytes, caller xrefs, four frozen parent actions, inner bytes and delayed
hashes. Synthetic success paths only. Rejections are adapter policy.
No captured execution, allocation failures, compiled comparisons,
normalization, relocation closure or gate claims.
