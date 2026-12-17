# RE-001 | What happens when a tracked lock leaves scope?

Foundation. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `043140db1f03cf49f10d462436a5f385ad28abb3`. Static evidence
and independently compiled Rust only. This continues
[lock order](../RE-001-node115-foundation-lock-order/README.md),
[diagnostic counts](../RE-001-node115-foundation-occurrences/README.md)
and [name lookup](../RE-001-node115-foundation-lock-names/README.md).

## Evidence

The [verifier](verify.py) scans .text for E8 destinations at the four
release FDE starts and decodes each candidate from the enclosing FDE start.
There are 435 direct calls in 150 distinct FDEs. For instance the normal
and unwind edges at `0x154c458` and `0x154c4b9` both point to `0x156f3b0`.
This census excludes indirect calls and tail jumps. It grants no caller
credit.

| Release | Direct calls | TLS destructor | Lock and popped row adapters |
| --- | ---: | --- | --- |
| 0x156f3b0 | 12 | 0x15b6ca0 | 0x14ce960, 0x14ce4e0 |
| 0x26e2610 | 258 | 0x26a05d0 | 0x25fff10, 0x25ffc10 |
| 0x4787f20 | 3 | 0x4780330 | 0x476a0f0, 0x476a070 |
| 0x4ecd950 | 162 | 0x4e39190 | 0x58296a0, 0x5829920 |

The first body clears the captured pointer at `0x156f3bd` before the
null test. An empty guard returns before touching TLS. For a live one, the
HELD cell is at fs:−0x1180. The sequence at `0x156f42d` reduces the length
before copying the last 56-byte row. The identity check at `0x156f472`
compares the serial, line, filename length and bytes. It ignores the
acquisition site. The borrow is released before the comparison. A missing
row and a different identity both reach the diagnostic at `0x156f4b7`.
The popped row is never restored.

The [implementation](../../../src/node115-base/src/lock_id.rs) represents
the nullable pointer as a one-shot captured closure. That choice reproduces
all four bodies. The nominal type remains inferred. Each diagnostic now
formats the message through fmt::Arguments, consistent with the encoded
length 23 for the eleven bytes of `bad lock_id` and slot `0x64e0120`.
The site at line 103 uses the same monotonic counter as lines 95 and 109.
The new isolated test removes or substitutes the stack row and checks
the actual stderr from the reconstructed test binary, including reports
1, 2 and 4 and silence on 3. Existing tests cover recursive tracking,
independent threads, reversal and panic cleanup.

## Comparison

[Records](records.json) and [raw rebuilt bytes](rebuilt.hex) retain full
FUNC/FDE comparisons. Four release bodies and four diagnostic adapters
add 2,540 first-party bytes with 2,170 raw equal. Two optional-row Debug
bodies add 688 rust-core bytes with 620 raw equal. Fourteen previously
registered bodies are rechecked separately. For each release the verifier
checks the shared TLS image, destructor, panic locations, clock, counter,
message, both Debug adapters, decimal formatter and stderr destination.
It binds the limited writer tables and both calls from each optional row
to its LockLocation formatter. The ten supporting bodies (clock, counter
and eight formatters) are checked without claiming their nested operands.
All 172 recorded displacement fields are individually bound. Four use the
existing GOTTPOFF initial-exec to local-exec rewrite with register and
TLS-offset checks. Other masks cover only four displacement bytes.
The two independent builds also reject 27 context changes, 24 opcode
mutations, 172 redirects and invalid TLS rewrites.

The earlier lock-order, occurrences and lock-names replays were repeated
twice. Their compiled text stayed identical. Their records now reflect
current compiler symbols and source coordinates. Order generation, the
full set of acquisition callers, unwind tables and component identity
remain outside this match. The Rust tracker exposes the diagnostics to
its caller and does not itself acquire an application lock.

## Offline replay

From the repository root with Rust 1.95.0 and cached crates, use fresh
output directories. The [build](build.sh) compiles the existing occurrences
driver directly with its pinned dependencies. [Validation](validation.txt)
includes the two replays and targeted test output.

```sh
p=research/work-items/RE-001-node115-foundation-lock-release
for rep in a b; do
    w=work/lock-release-$rep
    CARGO_TARGET_DIR="$PWD/$w/locks" cargo +1.95.0 build --release --locked --offline -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/replay" "$w/locks/release/deps"
    python3 -B "$p/verify.py" "$w/replay"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```
