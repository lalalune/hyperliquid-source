# RE-001 Lock identity names and key order

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated Foundation changes. Follows [the lock stack](../RE-001-node115-foundation-lock-order/README.md) and [diagnostic adapters](../RE-001-node115-foundation-occurrences/README.md).

## Reconstruction

The serial at +24 is the first hash input. In `0x154c700` the lock constructor obtains it from an atomic fetch-add at `0x154c71d`. In the hash calculation at `0x154c89e` through `0x154c8e3`, the product of the serial and `0xf1357aea2e62a9c5` is added to the mixed filename before incorporating the line number. Declaration in physical order gave equal lengths but unequal instructions in both name lookup and removal. Declaring the serial first left the field offsets unchanged, reproduced both complete functions, and enabled a raw match for the 679-byte hash of two identities. The edge checker calls that helper at `0x154b49e`, `0x154b68b` and `0x154ba89`.

In `0x1551df0` the key copy at stack +48 leaves the serial at +72. A miss takes that address at `0x155210c`, writes `bad lock_id_ref <serial>` with a newline to stderr and formats `unknown(<serial>)` using the same numeric formatter. This warning bypasses the occurrence counter. A hit clones the stored name. Both paths release the read lock before formatting the name, serial and caller location. [Tests](../../../src/node115-base/tests/lock_tracking.rs) check hash order, physical offset, live and stale display, and exact stderr from a single rebuilt test process.

The cleanup call at `0x154cccf` uses `0x64e1088` to reach `0x15516f0`. Release removes the name from `0x64f0130` before removing incident pairs from `0x64f0160`. The cells use the same initializer and distinct Once vtables referring to the same two callbacks. The integrated [lock code](../../../src/node115-base/src/lock_id.rs) now constructs the owner before inserting its name so it also exists on the unwind path.

## Evidence limits

[Records](records.json) preserve raw counts and four-byte relocation fields for seven complete FDEs. [The verifier](verify.py) binds every displacement, checks the two table cells, initializer, empty group, both dispatch tables, literals, locations and imported functions. Two existing handlers are rechecked without new credit. The pair hash is the Rust core BuildHasher specialization retained by the driver. The local String display is the copy reached from the rebuilt formatter. The original generic method names and dependency versions are inferred.

Production uses standard-library locks with poison recovery. [build.sh](build.sh) substitutes parking_lot and rustc-hash in a scratch copy, adapting guard handling and visibility for the independent code generation experiment. This keeps the standalone crate buildable offline. The constructor measured 1544 versus 1547 bytes and the order observer 2659 versus 2818. These, the remaining rehash paths, lock slow paths, linked table placement and whole component identity stay open. The replay uses Rust 1.95.0, one codegen unit, ThinLTO, optimization level 3, overflow checks and jemalloc. New code is MIT. Sysroot code is MIT OR Apache-2.0. Upstream dependencies retain their terms.

## Offline reproduction

From the workspace root, using the pinned [occurrences](../RE-001-node115-foundation-occurrences/Cargo.toml) dependencies cached locally. [Offline log](validation.txt) includes two independent builds, mutation checks and the integrated suite. No captured executable runs.

```bash
p=research/work-items/RE-001-node115-foundation-lock-names
deps=research/work-items/RE-001-node115-foundation-occurrences
w=work/foundation-wave20-integrated
for repeat in a b; do
    export CARGO_TARGET_DIR="$PWD/$w/registration-$repeat"
    cargo +1.95.0 build --release --locked --offline --manifest-path "$deps/Cargo.toml"
    out="$w/lockedges-names-$repeat"
    bash "$p/build.sh" "$CARGO_TARGET_DIR/release/deps" "$out"
    python3 -B "$p/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```
