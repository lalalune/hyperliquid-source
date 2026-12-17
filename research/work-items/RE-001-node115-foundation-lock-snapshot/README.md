# RE-001 | Held-lock snapshots in the second set of inlined lock scopes

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated changes.
No captured executable, runtime data or external service was used.

## Which allocation checks survive?

The [previous comparison](../RE-001-node115-foundation-lock-scopes/README.md)
matched 58 of 140 inlined scopes. At `0x4f160e2` and `0x4f1634a` the
remaining example at `0x4f15ce0` multiplies the stack length by 56. Each
time it compares the original length against `0x249249249249249`, the
largest whole number of LockLocation records that fit in isize::MAX bytes.
The unsigned branch admits equality. On the overflowing path the first
call at `0x4f160fa` reaches the capacity error handler through `0x64df498`.
Both the recursive and worker diagnostics copy the current stack. The
original comparison of Vec::clone eliminated these checks. Changing
inlining thresholds and retaining Vec allocation functions failed to
reproduce them.

The [comparison build](build.sh) reads the actual
[lock implementation](../../../src/node115-base/src/lock_id.rs). It
expresses only those two diagnostic copies as `as_slice().to_vec()`.
The verifier checks the entire derived source against these two changes.
This preserves element order, ownership and the lifetime of the borrow.
The Rust spelling in #115 is unknown. No emitted instructions or
intermediate representations were modified. The earlier Vec::clone
replay remains independent. Cloning via reserve and extend, or collecting
copied elements from an iterator, produced no matches in the same driver.

| FDE length | Additional scopes | Bypass / tracked transfers |
| ---: | ---: | --- |
| 2,353 | 7 | tail jump / call |
| 2,357 | 9 | tail jump / call |
| 2,359 | 1 | tail jump / call |
| 2,402 | 5 | call / call |
| 2,426 | 3 | tail jump / call |
| 2,431 | 3 | call / call |
| 2,456 | 7 | call / call |

The [verifier](verify.py) checks the held stack at TLS offset -0x1180
and the Rayon worker slot at -0x488. The 2,431-byte scopes have eight
held-stack references each. The other scopes have five. Every scope has
one worker reference. Both application
transfers select the same destination in each case. The target at
`0x4f10660` receives its site from R9 loaded at `0x5b2b2b7` and the
worker exemption in R8D cleared at `0x5b2b2d1`. Across 28 caller FDEs
all 44 decoded direct calls clear the exemption, including twelve sites
in net_utils/src/rw_lock.rs and seven each in node/src/node.rs and
node/src/consensus/server.rs. This does not establish whether tracking
was enabled or an individual call ran on a worker thread.

Two offline builds agree on the [records](records.json) and [raw
compiler bytes](rebuilt.hex). Of 83,816 bytes, 73,325 are equal before
normalization. All 72,623 bytes outside the recorded four-byte relocation
operands and verified initial-exec to local-exec TLS rewrites match.
The checks cover 2,634 operands, 70 capacity bound mutations, 35 entry
opcode changes and 35 broken operation pairs. Sixteen supporting bodies
match. The 509-byte collector differs from the 525-byte target. The
[acquisition build](../RE-001-node115-foundation-lock-acquire/README.md)
supplies a separate verified match. No support body receives new credit.

Three scopes pass two fields of a captured triple to the probe and use a
caller-provided result buffer. The two RPC sites at lines 129 and 155
call `0x4f21110` and `0x4f11940` respectively. Both select `0x4fbbf50`.
The connections.rs site at line 167 calls `0x4f0fce0`. There are 34
distinct destinations across the 35 scopes. These probes model calling
conventions only. Payload identity, 47 further large scopes, transitive
dependencies and full Foundation identity remain unresolved.

## Replay

[Offline validation](validation.txt) includes both runs. The
[synthetic test](snapshot.rs) forces recursion and a worker diagnostic,
checks both held rows, unwinds the inner scope and observes the original
outer stack followed by an empty stack. It runs only locally built Rust.
New code is MIT. Third-party packages retain their own terms.

```sh
p=research/work-items/RE-001-node115-foundation-lock-snapshot
for rep in a b; do
    w=work/lock-snapshot-$rep
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline -j2 \
            --manifest-path "research/work-items/RE-001-node115-foundation-${pair#*:}/Cargo.toml"
    done
    bash "$p/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/out"
    bash "$p/test.sh" "$w/out" "$w/rate/release/deps"
done
```
