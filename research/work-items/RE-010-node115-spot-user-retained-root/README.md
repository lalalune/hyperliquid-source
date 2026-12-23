# RE-010 · SpotUser after the last removal

Action dispatch and handlers, #3924, central arm 28. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `158ed5dd0e4ef2f1df8177603f7dcb048aaea5ee`. Static analysis only.

Does removing the last opt-out restore the first-insertion predicate?
The existing [Rust path](../../../src/action-dispatch/src/selection.rs)
used set cardinality to decide. It rejected flag 3 after a pair of
successful actions with flags 1 and 0. The interpreter accepts that third
action and restores membership.

## Observations

The direct call at 0x2bdc71d and wrapper call at 0x2c12f19 enter
0x2ceb570..0x2ceb8f5. The first zero-extends the byte at action +8, the
second zero-extends bpl. With no override and sends enabled, the load
at 0x2ceb6dd tests the word at state +0x648. The other two words at
+0x650 and +0x658 are consistent with tree height and element count.

| Lookup | Test | Accept | Reject |
|---|---|---|---|
| Null root | 0x2ceb7c5 | insert for 1 | 0x148 otherwise |
| Key absent with root | 0x2ceb81f | insert for odd | 0x148 for even |
| Key present | 0x2ceb798 | remove for even | 0x147 for odd |

0x2ceb7b5 calls 0x243f0e0. The removal passes through 0x1d5d520 and
0x1d51f20. A leaf with no parent loses its last key, and the count at
state +0x658 falls to zero. The pointer at +0x648 still addresses the
same leaf with a zero u16 at +0xe6. The next insertion through 0x26dc590
uses 0x1c64f90 with that leaf. The allocator is called only once across
the three requests. The [ledger](../../../src/action-dispatch/src/rewards.rs)
preserves the distinction as a bit when the set is empty. An empty
snapshot needs the original root state to reconstruct it. Default is fresh.

## Evidence

Change types: non-ui

Test results: [Rust regression and module checks](tests.log). The [test](../../../src/action-dispatch/tests/handler_admission.rs) compares reply and final membership for every flag and setup. Python 3.14.10, Rust 1.95.0, Linux x86-64.

Proof of change: [Flags](flags.tsv) contains all 256 bytes for each of four preconditions. Success is 0, rejections are decimal u16 tags, and membership bits 1 and 2 denote the caller and the other key. Fresh starts without a root. Removed, member and other are constructed by invoking the same handler. Changing just the null-root comparison in the decoder changes 127 cases. Changing just the rooted miss changes 254.

Runtime logs: [Offline interpreter output](offline.log) includes exact FDE bounds, original body hashes, both call sites and corruption controls. [Checks](tests.log) includes the original failure. No node process or live inputs were used.

```sh
q=research/work-items/RE-010-node115-spot-user-retained-root
python3 -B "$q/replay.py" | diff - "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
m=src/action-dispatch/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m"
cargo +1.95.0 test --offline --locked --manifest-path "$m" --release
cargo +1.95.0 clippy --offline --locked --manifest-path "$m" --all-targets --no-deps -- -D warnings
```

[Replay](replay.py) reads the digest-pinned image as data with
`tools/x86_115.py`. Use `--write` to regenerate the TSV. It models the
two imports memcmp and memmove and a single 232-byte allocation. Five
tree helpers run under interpretation. There are at most two keys and no
splits, internal-node merges or allocation failures. The full range of
raw flags tests the handler boundary. Reachability of noncanonical values
through decoding remains unknown. This result makes no additional compiled
byte claim, applies no relocation masks and changes no acceptance gate.
