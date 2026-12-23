# RE-012 #3911 | Terminal socket reads on an expired deadline

Transport, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 99a03bc4d7d85c5be35696390bcbdad5fd99c9c0. The parent replay checked
EOF and error separately from expiration. This extends
src/net-utils/tests/frame_reader_replay_115.rs against Stream::read_bytes
with the existing async-tcp lockfile. Production behavior already agreed.

## Evidence

static.log includes tool versions and focused ELF VA bytes. replay.log
records exact FDE bounds and relative slots. RPC 0x5ab4390 uses 0x5ab3a50
for both reads, listener 0x2b788e0 calls 0x2b780d0 for the header and
0x2b698f0 for the body. After socket 0x5cdfa50, zero progress on success
constructs kind 37 via slot 0x64e0750. Both that error and the injected
socket error reach 0x4ece740 or 0x2a026d0. Replacing 37 with 21 in
interpreter memory changes all six EOF observations. No target file edits.

Each first poll supplies one byte of header or a complete header and one
body byte then Pending. After suspension the second supplies another byte
and EOF, socket error or Pending with the timer scripted elapsed. Only
Pending reaches slot 0x64e1358 a second time. All twelve body failures
retain the allocation across Pending then pass the original pointer and
size once to 0x635de30. Neither marker triggers a decode report.
These observations support ready-first resolution and body cleanup.
The interpreter uses the parent's scripted socket, allocation, error
boxing, clock and timer boundaries. No captured binary execution.

## Reproduce

Run from the root. The initial vectors.tsv generation used --write.
Like the parent TSV, T marks elapsed. Empty trailing columns are omitted.
Rust advances paused Tokio time 61 seconds and compares readiness,
remaining read sizes, request deltas, error kinds and text, alerts and
codec counters. Native state tags, timer invocation counts and pointer
release are interpreter observations only.

```sh
set -eo pipefail
q=research/work-items/RE-012-i3911-frame-reader-replay/terminal-race
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/static.sh" | diff - "$q/static.log"
python3 -B "$q/replay.py" | diff - "$q/replay.log"
cargo +1.95.0 test --locked --offline --manifest-path src/net-utils/Cargo.toml --features async-tcp --test frame_reader_replay_115
```

before.log and after.log retain Cargo result tails. Both tests passed,
62 original and 18 new traces. No compiled comparison, masks, helper
closure, registration or gate claim. Next trace cancellation during
a suspended body read separately from a terminal socket result.
