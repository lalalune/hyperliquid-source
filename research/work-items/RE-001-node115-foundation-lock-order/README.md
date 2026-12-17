# RE-001 Lock identity, recursion and order witnesses

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated Foundation work. This extends the [TLS identity scan](../RE-001-node115-tls-lock-id/README.md) and the [zero-result wrappers](../RE-001-node115-zero-result-wrappers/README.md). The question is which identity a thread holds and when a pair becomes a diagnostic.

## Linked observations and reconstruction

* The constructor at `0x154c700` takes an atomic fetch-add result from zero-initialized storage at `0x64ffe58`. It copies a file slice and line from the supplied Location, stores the old counter at +24 and initializes +32 to zero. The [previous formatting witnesses](../RE-001-node115-foundation-byte-matches/thinlto.rs) used stand-ins for inner types. The vtable at `0x63fddf8` used by both `0x1544000` and `0x15440e0` describes a 32-byte value aligned to eight. Its handler `0x1551df0` looks up a separate name, falls back to `unknown({})`, and renders the name, decimal serial and code location. In [lock_id.rs](../../../src/node115-base/src/lock_id.rs) only the owning ID carries the detection flag. Stack entries contain the inner key and a second, 24-byte acquisition location.
* At `0x154cd10` the disabled case returns immediately. The enabled case scans 56-byte rows. Equality requires the serial, line, file length and file bytes. The reconstructed TLS object has the same initial 40 bytes as the start of PT_TLS, including the aligned empty vector pointer at +16. Both accesses in the probe and the accessors at `0x154d330` and `0x4774fa0` resolve to FS minus 4480. The accessor at `0x154d330` is used through `0x63fddb8`. Slot `0x64dffe0` reaches the probe.
* The lazy callers at `0x14c2a40` and `0x14c2b50` take the two cold paths through `0x15d3214` and `0x15d32ae`. Both vtables refer to the same callbacks. The initializer owns a copy of the supplied name, calls the constructor with `base/src/lazy_mutex.rs:35:29` and sets +32 to one. [lazy_mutex.rs](../../../src/node115-base/src/lazy_mutex.rs) drops an unused payload on reentry and returns true. On admission the wrappers invoke the payload and return zero. The API models this instrumentation only. Payload locking remains external.
* The acquisition at `0x15d3400` scans before pushing. A duplicate constructs an empty violation vector and still pushes the acquisition. On a miss, `0x153fc80` filters the prior stack in order via `0x64e0f20`. Its target `0x154b3b0` checks the forward pair under a read lock. On a miss it takes a write lock and checks the reverse pair. A reverse hit copies the reverse edge, prior witness and two current rows into a 224-byte report. Otherwise a second forward check preserves an existing witness or inserts a 112-byte pair and witness. The wrapper at `0x154c2c0` calls a parallel acquisition body at `0x15d40f0` sharing that filter. Release reaches `0x156f3b0` on return and unwind, pops the last row and compares its key. Destruction at `0x15516f0` removes the name and scans the shared pair table for the identity in either position.

The [tests](../../../src/node115-base/tests/lock_tracking.rs) cover duplicate names, disabled tracking, repeated acquisition, cross-thread order, stable witnesses, suppressed reentry, payload cleanup and unwind. A private test checks removal of both incident edges without disturbing an unrelated one. The Rust implementation uses standard-library locks with poison recovery, relaxed counter ordering and a callback for diagnostics. The [occurrences replay](../RE-001-node115-foundation-occurrences/README.md) now covers the diagnostic counter and bounded Debug handlers. Both lock replays retained the same 14 source bodies after integration. The [lock names replay](../RE-001-node115-foundation-lock-names/README.md) covers missing names, pair hashing and release. Complete payload behavior and linked acquisition remain open.

## Byte scope

One first-party function matches, `LockId::is_held` at `0x154cd10` with 258/299 raw equal. Thirteen separate sysroot bodies match across 1,594 bytes, 1,381 raw equal. The [verifier](verify.py) compares complete FUNC extents with complete FDEs. It resolves both Once method slots, all data locations, imports, the destructor addresses, the shared TLS offset and call destinations. The [records](records.json) retain raw differences and masks for all 62 operands. Four GOTTPOFF operands require the register-preserving initial-exec to local-exec rewrite checked by the repository comparator. Every other mask covers a four-byte displacement only. The [hex](rebuilt.hex) comes from compiler objects. The [log](validation.txt) includes two builds and negative controls. The context instructions, owner hashes and prior formatting probes add no bytes. The later lock names packet closes lookup and pair purge. The [release packet](../RE-001-node115-foundation-lock-release/README.md) subsequently closes all four pop bodies. The constructor, violation generator and full component identity remain open.

## Reproduce

Use the locked allocator dependencies of the [map helper replay](../RE-001-node115-foundation-map-helpers/README.md) in its two build directories. New code is MIT. Rust standard library code is MIT OR Apache-2.0. The allocator retains its upstream terms. No captured executable runs.

```bash
packet=research/work-items/RE-001-node115-foundation-lock-order
w=work/foundation-wave20-integrated
for repeat in c d; do
    deps=$w/helpers-$repeat/release/deps
    out=$w/replay-locks-$repeat
    mkdir -p "$out"
    printf '%s\n' 'fn main() { locks::retain(); }' > "$out/driver.rs"
    flags=(--edition=2024 -C opt-level=3 -C codegen-units=16 -C overflow-checks=yes -C save-temps --out-dir "$out" -L "dependency=$deps")
    rustc +1.95.0 --crate-name locks --crate-type rlib "${flags[@]}" -C embed-bitcode=yes -C relocation-model=pic --extern "tikv_jemallocator=$(echo "$deps"/libtikv_jemallocator-*.rlib)" "$packet/lib.rs"
    rustc +1.95.0 --crate-name driver "${flags[@]}" -C lto=thin --extern "locks=$out/liblocks.rlib" "$out/driver.rs"
    python3 -B "$packet/verify.py" "$out"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --locked --offline
```
