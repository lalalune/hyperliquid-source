# RE-005 #3912 action-wire isolated margin and leverage

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 9b46bdb3906c8d48fe6a06e7e3db880f1b3921d8. Independent MIT Rust.

## Evidence

Change types: non-ui

Proof of change: base rejected all 256 valid requests. At 0x2bcbbf0
the word minus 134 indexes signed offsets at 0x6095dc. Each selected
arm passes record+8. Record offsets below include the tag, in decimal.

| Tag | Call VA | Serializer VA | Fields after type in wire order | Minimum bytes |
|---|---|---|---|---|
| ab | 2bcc252 | 25e4cd0 | asset u32 +16, isBuy +20, ntli i64 +8 | 21 |
| ac | 2bcdf05 | 291a670 | asset u32 +32, leverage pointer +16 and length +24 | 36 |
| ad | 2bcdb6e | 25e3080 | asset u32 +12, isCross +16, leverage u32 +8 | 17 |

At 0x25e4e84 updateIsolatedMargin calls 0x25e8e80. Signed branches
at 0x25e8e8c, 0x25e8ec1, 0x25e8f0e and 0x25e8fbf separate the
negative widths. The Rust projection preserves negative fixints,
uses big endian signed payloads below -32 and uses the existing
unsigned encoding for nonnegative inputs. Top-up at 0x291a7b7
passes a byte span to 0x25e8bf0. Update at 0x25e323d instead passes
zero-extended leverage to 0x25e9f10.

Test results: 128/128 paired writers agree across 32 flag combinations,
20 signed samples including both extrema, u32 boundaries, both flags
and strings through 256 bytes. Rust matched 256/256 direct and delayed
outputs. 960/960 invalid tags, short records, bad flags and corrupt
spans rejected. tests.log records 30 passes per profile including all
shorter extents. Next connect TWAP cancel to the delayed caller.

## Reproduce

Linux x86-64 at repository root. Versions in offline.log. Unchanged
Cargo.lock. The existing type-only-and-schedule interpreter driver and
wei-record-dispatch/check.py compile the adapter with rustc --edition=2021 -O.
The account-vault-records probe supplies the synthetic snapshot base.

    p=research/work-items/RE-005-node115-delayed-action-wire/margin-leverage-widths
    python3 "$p/compare.py" | diff - "$p/offline.log"
    for opt in '' --release; do cargo test --locked --offline --manifest-path src/node115-signed-action-four-field/Cargo.toml $opt; done
    (cd "$p" && sha256sum -c MANIFEST.sha256)

For before.log use the same compare.py from a temporary working directory
containing the base revision's src tree and a symlink to the repository's
tools directory, with RUSTUP_TOOLCHAIN=1.95.0. Retain the version lines,
writer summary and first assertion. Tested Rust source SHA-256

    4c2901f1321417e5d1eb83a73d8972627ad66207fee48aee58a126b7ba431e55  src/node115-signed-action-four-field/src/string_record.rs

Runtime logs: offline.log contains raw ELF instructions (text offset VA
minus 4096), FDE hashes, dispatch data, MessagePack bytes and envelope
hashes. Static interpretation only, with preallocated successful writes.
No captured execution. Rejection of malformed records is adapter policy.
No compiled match, masks, relocation or helper closure, or gate request.
