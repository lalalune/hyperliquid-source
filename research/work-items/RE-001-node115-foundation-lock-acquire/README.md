# RE-001 | How does a lock acquisition interact with the held stack?

Foundation for Linux x86-64 node #115. SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `043140db1f03cf49f10d462436a5f385ad28abb3` plus the integrated
Foundation reconstruction. This follows [lock release](../RE-001-node115-foundation-lock-release/README.md).
Only static target analysis and independent offline builds were used.

## Evidence and reconstruction

At `0x154c2d9` a zero detection byte bypasses tracking. Otherwise the caller
copies its file, length and line and passes them with a reference to the lock
reference and accessor cell `0x63fddb8` to `0x15d40f0`. Its four siblings
also call through the supplied cell. This permits the lookup, push and
recursive snapshot to occur within one LocalKey borrow scope, with separate
short-lived RefCell borrows. The [verifier](verify.py) checks the accessor
binding and the three borrow-panic sites at lock_id.rs lines 73, 98 and 108.

In the first copy at `0x15d3400` a matching identity skips collection.
Otherwise the call at `0x15d3559` collects violations by scanning held rows.
The collector calls through `0x64e0f20` to `0x154b3b0` for the first
violation and for subsequent rows. This is a 224-byte result per violation.
The line 95 report precedes stack growth. The helper at `0x14caaf0` doubles
capacity with a minimum of four, using size 56 and alignment eight.
On recursion the duplicate row is pushed before cloning the stack and
reporting at line 109. The release call at `0x15d399e` protects the
recursive diagnostic on unwind. The normal path frees temporary collections
before returning the guard. The caller can then report an unexpected Rayon
thread index at `0x154c385` before invoking its payload at `0x154c44e`.
That separate check remains outside this implementation.

[LockId::scoped](../../../src/node115-base/src/lock_id.rs) follows this lifetime.
The existing with_tracking callback can still take the collected diagnostics
for inspection. Neither API acquires a payload mutex. [Tests](../../../src/node115-base/tests/lock_tracking.rs)
cover caller locations, disabled tracking, retained first witnesses after
reversal, recursive unwinding, multiple vector growths and outer cleanup.

## Comparison

Within the 150 direct release callers there are 145 FDEs with a direct
collector call and references to both formatting adapters. Counts for
`0x153fc80`, `0x2343b10`, `0x477d230` and `0x5b6f7f0` are 4, 86, 1 and 54.
The [records](records.json) retain their digests and decoded sites.
Five complete 1,501-byte LocalKey::with functions match. The other 140
larger callers receive no credit here.

Both builds reproduce 34 full FDEs across 13,829 bytes. Four new first-party
diagnostic adapters cover 480 bytes with 406 equal raw bytes. Twelve new
sysroot bodies cover 9,912 bytes with 8,915 equal raw bytes. They include
the five LocalKey wrappers, four collectors and three Debug implementations.
The other 18 intervals were already registered. [Rebuilt bytes](rebuilt.hex)
are unlinked ET_REL FUNC sections. Only four-byte relocation fields are
masked. The verifier checks all 348 destinations including imports, literals,
source locations and vtables. One pair of finish_grow symbols resolves to the
same target after checking identical code and relocation operands. Controls
reject 19 site changes, 34 opcode changes and all 348 redirects.

Sixteen supporting routines are compared separately without binding all
their nested operands. Release support uses the GOTTPOFF to local-exec
relaxation and checks the held stack offset. The order observer remains
unequal, as do standalone constructor builds. The stack growth helper
initially compiled to 38 bytes. Retaining additional vector instantiations
gave the 100-byte target body with 16 codegen units. One codegen unit gave
94 bytes. These findings establish neither original Rust names nor whole
component identity. The prior lock order, occurrence, name and release
replays emitted unchanged text after the source change. Their saved
compiler symbols and source coordinates have been refreshed.

## Offline replay

The [driver](lib.rs) compiles the actual lock module and the occurrence
counter with the same comparison table and allocator as the earlier
[occurrence packet](../RE-001-node115-foundation-occurrences/README.md).
The production module keeps standard library synchronization. Use fresh
directories and the pinned cached crates. See [validation](validation.txt).
New work is MIT. Upstream and sysroot code retain their licenses.

```sh
p=research/work-items/RE-001-node115-foundation-lock-acquire
for rep in a b; do
    w=work/acquire-$rep
    CARGO_TARGET_DIR="$PWD/$w/deps" cargo +1.95.0 build --release --offline --locked -j2 \
        --manifest-path research/work-items/RE-001-node115-foundation-occurrences/Cargo.toml
    bash "$p/build.sh" "$w/build" "$w/deps/release/deps"
    python3 -B "$p/verify.py" "$w/build"
done
cargo +1.95.0 test --manifest-path src/node115-base/Cargo.toml --offline --locked
```
