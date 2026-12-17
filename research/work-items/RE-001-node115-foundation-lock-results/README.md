# RE-001 | Results crossing a tracked lock release

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local
changes. Static analysis and offline Rust tests only.

## How do these wrappers return the operation result?

The [previous snapshot comparison](../RE-001-node115-foundation-lock-snapshot/README.md)
left 47 of 140 large lock scopes open. The [new driver](build.sh) uses the
same lock implementation and slice snapshots with three additional probes.
Each keeps the application call opaque. The two possible transfers in each
body must share a target. The bypass jumps to the operation. The tracked
path calls it and preserves the result through `0x4ecd950`.

| Lock scope | Operation | Return registers | Caller file and line |
| --- | --- | --- | --- |
| 0x4f13fd0 | 0x4fbba00 | RAX | consensus/rpc.rs 139, two calls |
| 0x4f24140 | 0x4fbc8f0 | RAX | connections.rs 164 |
| 0x4f295c0 | 0x4fbc7e0 | RAX | consensus/rpc.rs 112 |
| 0x4f29f00 | 0x4fbc7e0 | RAX | consensus/rpc.rs 113 |
| 0x4f16620 | 0x4fbde20 | RAX, XMM0 | nv_stream.rs 342 |
| 0x4f22d90 | 0x4fbde20 | RAX, XMM0 | consensus/server.rs 737 |

The caller at `0x5a817b6` saves XMM0 and RAX in sequence. At `0x5a79582`
the first three instructions after the call store XMM0, move its bits to
RCX and load the mask 0x7fffffffffffffff. Both wrappers save a double
with MOVSD. This supports a word and f64 pair for the ABI probe. At
`0x4f14045` the bypass loads the first two words of the capture through
RSI. The other word-return wrappers pass only RSI as the operation's
first argument. All seven direct calls clear the worker exemption.
Actual argument types, payload bodies and lock state remain open.

## Checks

[Two builds](validation.txt) agree on [all six records](records.json)
and [compiler bytes](rebuilt.hex). Across 14,312 new bytes, 12,523 match
raw and all 12,404 outside the comparison masks match. The [verifier](verify.py)
checks four-byte relocations and initial-exec to local-exec TLS rewrites.
Each wrapper has five held-stack accesses at -0x1180 and one worker slot
at -0x488. The 16 matching support bodies receive no additional credit.
The same 509-byte collector differs from 525 target bytes and the
[separate acquisition comparison](../RE-001-node115-foundation-lock-acquire/README.md)
is rechecked. Controls change the capacity bounds, entry opcodes, operand
destinations and operation pairs. Both builds pass the recursive worker
unwind test.

99 of the 140 large scopes now have relocation-qualified comparisons.
The [owned capture negatives](../RE-001-node115-foundation-lock-scopes/README.md)
remain among the 41 unresolved. No application or full Foundation
identity claim. New code is MIT. Dependencies retain their licenses.

## Replay

```sh
p=research/work-items/RE-001-node115-foundation-lock-results
for i in a b; do
    w=work/lock-results-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    bash "${p%-results}-snapshot/test.sh" "$w/out/snapshot" "$w/rate/release/deps"
done
```
