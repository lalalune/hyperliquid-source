# RE-001 | Returning a critical-message count through lock tracking

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF and offline Rust comparisons.

## Which result survives release?

At `0x150b607`, the caller builds three references on the stack.
The third points at `0x64efe48`, named `crit_msg_n_occurrences` by
the string at `0x465b1b`. The identity begins 24 bytes into that object.
The call at `0x150b63f` sets the worker allowance to one and supplies
`base/src/lazy_mutex.rs:46:17` as the caller location.

Both paths through `0x154c0c0` invoke `0x1545390`. With tracking
enabled, the caller saves RDX in RBX at +396, releases through
`0x156f3b0`, and restores RDX at +409. Both paths clear EAX at +422.
The caller checks for status one before the unsigned comparison of
RDX against the supplied threshold at `0x150b723`. A count strictly
below that threshold skips the next lazy operation on this path.
The two-word Rust result models these register effects. The original
source type remains unknown.

## Comparison

The [worker packet](../RE-001-node115-foundation-lock-worker) includes
an earlier 507-byte candidate. A four-unit trial produced 499 bytes.
The [build](build.sh) specializes the tracking method to a zero status
and a forwarded second result, alongside a [borrowed operation](driver.rs)
that can unwind. With 16 codegen units and ThinLTO, the complete 501-byte
tracking body matches after relocation checks. There are 415 raw equal
bytes and 410 of 410 equal outside relocation and worker TLS rewrite
fields. The [verifier](verify.py) binds all 22 operands, including the
worker slot at -0x488, and rejects a redirected field at every site.
It rechecks 12 helpers totaling 4,054 bytes without extra credit.

The complete 52-byte exception table at `0x17992c` agrees. The tracked
operation unwinds to +474 to release the guard. The bypass call needs
no cleanup here. The [tests](checks.rs) preserve u64::MAX, check the
held state during both paths and check cleanup for panics before and
inside the operation. The local operation is 92 bytes versus 1,377.
Only the tracking function is registered here. No node execution,
alert dispatch or component identity is claimed.

See [object bytes](rebuilt.hex), [bindings and controls](records.json)
and [offline output](validation.txt).

## Migration

The packet comes from [PR #11149](https://github.com/lalalune/hyperliquid-source/pull/11149)
at `7adac285933c50483f273e3400e0e67514ae64f7`, whose builds used edition 2024.
Both builds in the [log](validation.txt) use edition 2021 with rustc 1.95.0,
optimization level 3 and checked overflow. The object bytes are unchanged. The
[preparation script](../RE-001-node115-foundation-lazy-admission/edition2021.py) writes two let chains
of the lock module as nested tests, because edition 2021 has none.
Registered as one first-party Foundation window (501 bytes).
No gate change.

## Replay

Run from the repository root with the pinned offline cache.

```bash
stem=research/work-items/RE-001-node115-foundation
for i in a b; do
    w=work/lazy-count-$i
    for pair in rate:occurrences rayon:pool; do
        CARGO_TARGET_DIR="$PWD/$w/${pair%:*}" cargo +1.95.0 build --release --locked --offline \
            --manifest-path "$stem-${pair#*:}/Cargo.toml"
    done
    bash "$stem-lazy-count/build.sh" "$w/out" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$stem-lazy-count/verify.py" "$w/out"
done
```
