# RE-012 | How does the LZ4 peer array format counters?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base `043140db1f03cf49f10d462436a5f385ad28abb3`. This extends the
[endpoint comparison](../RE-012-node115-report-endpoints/README.md)
and [aggregate JSON comparison](../RE-012-node115-report-json/README.md)
using the unchanged [reporter](../../../src/net-utils/src/tcp/asynchronous/logs.rs).

## Observations

The peer call in the poll at `0x4785346` goes to `0x476f4a0`. Its frame
call at `0x476f616` goes to `0x4774080`, which calls `0x4776de0` at
`0x477410b`. The two row paths have the same six data operations.

| Operation | First row | Later rows |
| --- | --- | --- |
| Write the key through 0x4781f10 | 0x4776e3f | 0x47770c4 |
| Format the first u64 through 0x4779320 | 0x4776e7d | 0x47770f7 |
| Copy its digits | 0x4776eaa | 0x477712a |
| Format the second u64 through 0x4779320 | 0x4776ee2 | 0x4777166 |
| Copy its digits | 0x4776f15 | 0x4777196 |
| Format a finite ratio through slot 0x64e13d0 | 0x4776fbe | 0x4777223 |

Nonfinite values produce JSON null. The finite paths copy the resulting
bytes at `0x4776ff7` and `0x4777257`. The initial zero-length branch
bypasses both row paths. The aggregate count fields use a different
helper at `0x4776000`.

## Compiler comparison

[build.py](build.py) extracts the private key declaration and Serialize
implementation, then compiles [rows.rs](rows.rs) with the two production
row types. An I/O error drop and itoa's u64 formatter are also retained.
The dependency inputs come from the locked serde_json 1.0.154 raw_value
report build with serde_core 1.0.228 and itoa 1.0.11. This is a separate
compile-only root for the code generation experiment.

| Code generation units | Peer loop | Count callee | Traffic loop |
| ---: | ---: | --- | ---: |
| 2 | 2006 | itoa u64 write | 1295 |
| 16 | 1463 | serde_json tuple element | 1295 |

Changing just that option reproduces the two peer loop shapes. The
16-unit bytes also equal the Cargo peer loop. The two builds give the
same traffic loop. The 1406-byte result with the earlier dependency
inputs remains in the endpoint packet. The node's build settings
remain unknown.

[proof.py](proof.py) follows both typed function pointers and the
linked poll, checks the complete FDE and STT_FUNC extents, then checks
all 36 calls in the 2006-byte loop. These include 22 reserve calls.
Only four-byte PLT32 and GOTPCREL operands are masked. 1896 bytes are
raw equal and all 1862 unmasked bytes agree. All 36 redirected calls
and 1862 unmasked mutations fail the corresponding checks. The
[records](records.json) include native bytes, relocation fields,
destinations and offsets in the decoded [compiler bytes](rebuilt.hex).

This qualifies one dependency window. Six supporting matches are
already counted. The isolated endpoint callee is 1159 bytes against
811. The linked build from the same source reproduces the 811-byte
callee separately. The proof preserves the mismatch, checks the shared
key symbol in the isolated build and checks the linked callee against
the previous object hash. No joint graph or ELF identity is claimed.

## Reproduction

Run from the repository root with Bash, rustc 1.95.0, cached dependencies
and Python 3.14.10. GNU objdump 2.47 with Intel syntax and no raw
instruction bytes was used over the FDEs. No captured code or compiled
report drivers were run.

```bash
set -eu
p=research/work-items/RE-012-node115-lz4-rows
j=research/work-items/RE-012-node115-report-json
export RUSTFLAGS=-Csave-temps
for pass in a b; do
    export CARGO_TARGET_DIR="$PWD/$(mktemp -d work/rows-$pass.XXXXXX)"
    cargo +1.95.0 build --release --offline --locked --features raw-value \
        --manifest-path "$j/Cargo.toml" --message-format=json > "$CARGO_TARGET_DIR.json"
    python3 -B "$p/build.py" "$CARGO_TARGET_DIR.json" "$CARGO_TARGET_DIR/rows"
    python3 -B "$p/proof.py" "$CARGO_TARGET_DIR" "$CARGO_TARGET_DIR/rows"
done
rustfmt +1.95.0 --edition 2024 --check "$p/rows.rs"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline validation log](validation.txt) covers the two replays and
the repository checks. The fresh build moved the unmatched frame's
array operand from +173 to +174. The replay follows its unique sequence
symbol. The aggregate packet's fixed caller offsets also failed on this
build. The [alternate trace](../RE-012-node115-report-json/inlined.json) now
replays all four feature cases with the same integer body checks. No production
defaults, milestone gates, network state or chain data changed.
