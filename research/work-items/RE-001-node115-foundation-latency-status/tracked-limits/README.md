# RE-004 #3906 — failed reload reports during a latency check

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The parent probe (4de5fd5928714f3d7b6384b3ee0d83cf01829224) already models
two conditional reads. The integrated guard took only a snapshot. This change
connects `TrackedFile<LatencyLimits>` to that decision while keeping the
snapshot API. The integration and negative control were tested on
`e40e95c418cb9f2fdd47bc15a61ed21804ffbabe`.

## Evidence

[Selected instructions and data](sites.txt) use ELF virtual addresses within
the parent classifier's reviewed range `0x5a30130..0x5a305da` and its format
string. Missing keys branch to `0x5a304f0` before the file load. On a hit the
checks at `0x5a3031d` or `0x5a30553` test file +0x40. A pending error reaches
the call at `0x5a303a4`. The binary64 comparison at `0x5a303af` against +0x18
uses JBE to skip the second read for lesser, equal or unordered values.
Otherwise +0x40 is checked again through RBX. The second call at `0x5a3043b`
precedes the mode test at +0x20, even when enforcement is disabled.

Both calls reference the failed-load format at `0x443c67`. The [parent
operands](../records.json) resolve the location to
`base/src/file_mod_time_tracker.rs:62:13` and slot `0x64e0b18` to
`0x150b310`. We model calls to the reporter. Downstream suppression or
emission remains outside this check.

## Reproduce offline from the repository root

```sh
p=research/work-items/RE-001-node115-foundation-latency-status
sha256sum artifacts/node/115/hl-node
grep '^0x5a30130' work/index/node-115-fde.tsv
objdump -d -Mintel -w --start-address=0x5a30130 --stop-address=0x5a305da artifacts/node/115/hl-node
objdump -s --start-address=0x443c67 --stop-address=0x443c92 artifacts/node/115/hl-node
python3 -B "$p/rebuild.py"
python3 -B -m unittest -v tests.test_node115_foundation_latency_status
export CARGO_TARGET_DIR=work/re004/target
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --test file_mod_time latency_reports_failed_loads_only_for_fields_read
cargo +stable test --locked --offline --manifest-path src/node115-base/Cargo.toml --test latency_fault --test file_mod_time --test ema
```

[Replay](replay.txt) records versions, hashes and five passing tests including
code and operand mutations. The existing probe masks 21 four-byte relocation
fields and checks their destinations across one 1,194-byte window. No captured
code ran. No new byte comparison or gate is claimed for the integrated Rust.

[Baseline](base.txt) has the three suite summaries in EMA, file, latency
order at `3c6247f897a87e8b44e247e16845c11f529dedf7` (unchanged crate on
refresh). For the [negative control](before.txt) use the new test on the
unmodified library and replace both `source.latency_fault(row, now, callback)`
calls with `node115_base::guards::latency_fault(row, source.value(callback), now)`.
This eager composition reports once instead of twice one ULP above 0.5.
[After](after.txt) shows the same focused run and all 15 suite tests passing
on stable 1.97.1. The synthetic file exercises clean and failed loads across
six cases, including an unordered threshold and a sanitized infinite sample.
Existing warnings concern unused bitflags patching, anyhow lifetimes and chrono cfg.

Map lookup and the original row ABI remain outside this API. Next, verify
how the reporting sink handles two consecutive calls from the same location.
