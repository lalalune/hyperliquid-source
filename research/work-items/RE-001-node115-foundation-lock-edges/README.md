# RE-001 | Which observed lock order survives a race?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` with integrated
Foundation changes. Static evidence and independently built Rust only.

## Findings

All eight call sites in the four [acquisition collectors](../RE-001-node115-foundation-lock-acquire/README.md)
use GOT slot `0x64e0f20`. Its target is the 2,818-byte FDE at `0x154b3b0`.
The first 64-byte key is assembled in held, requested order at stack
offset 144. The next key reverses the two identities. All three probes
use the same [679-byte pair hash](../RE-001-node115-foundation-lock-names/README.md).

| Hash call | Key and held guard | Hit |
| --- | --- | --- |
| 0x154b49e | Forward under read | 0x154b81d releases shared access and returns None |
| 0x154b68b | Reverse under write | 0x154b845 takes the stored witness and reports the conflict |
| 0x154ba89 | Forward under write | 0x154bc2d skips insertion and retains the first witness |

The read lock is released at `0x154b633` before exclusive acquisition at
`0x154b65f`. This gap allows another thread to record either order.
A reverse hit copies the 64-byte key, 48-byte witness and both 56-byte rows
into the 224-byte report at `0x154b92a`. It does not insert an opposing edge.
On a miss the final vacant path reaches `0x154bc95` before copying the two
call locations. Each entry is 112 bytes. The normal write release at
`0x154bda7` precedes the empty result store at `0x154bdb9`.

The [implementation](../../../src/node115-base/src/lock_id.rs) uses
or_insert_with to defer constructing the witness and drops the writer
before returning None. An eager version in an earlier one-unit build gave
2,659 bytes. In a two-unit trial the lazy version with implicit release
gave 2,792. The explicit release reproduces the target in both final builds.
The [concurrency test](../../../src/node115-base/tests/lock_tracking.rs)
synchronizes two threads before attempting opposite orders. Exactly one
observes a reversal. Its stored witness corresponds to the winning pair.
The test permits either thread to win and does not force a particular
interleaving inside the routine.

## Evidence and limits

[Raw reconstructed text](rebuilt.hex) and [records](records.json) preserve
the complete FUNC/FDE match. There are 2,537 equal raw bytes. The
[verifier](verify.py) binds all 71 four-byte relocation fields, including
the lock table at `0x64f0160`, its initializer, both Once entries, the
three hash calls, parking_lot operations and rehash destination. It checks
the four supporting code bodies separately. Both builds reject changes
to 17 context sites, the entry opcode and every masked displacement.
The earlier order, release and acquisition replays were repeated with
unchanged rebuilt text. Their records now reflect current source lines.

The [comparison build](build.sh) reuses the lock-names driver and substitutes
parking_lot and rustc-hash for the standard library providers in a temporary
copy. The production implementation retains poison recovery. The rehash
callee at `0x155a430` measured 1,781 versus 1,915 bytes. Two exclusive
slow paths also differ in extent. No nested comparison, lock constructor,
linked placement or component-wide identity is credited by this packet.
New code is MIT. Dependencies retain their own licenses.

## Offline replay

Use Rust 1.95.0, locally cached dependencies and fresh output directories.
See the [validation log](validation.txt).

```sh
p=research/work-items/RE-001-node115-foundation-lock-edges
for rep in a b; do
    w=work/lock-edges-$rep
    CARGO_TARGET_DIR="$PWD/$w/locks" cargo +1.95.0 build --offline --release --locked -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/locks/release/deps" "$w/build"
    python3 -B "$p/verify.py" "$w/build"
done
cargo +1.95.0 test --offline --locked --manifest-path src/node115-base/Cargo.toml
```
