# RE-010 #3924 scheduled cancellation and final user removal

Action-dispatch, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
MIT. Base e4e70cf2f0890ed3970aa17326ea4bba1ca064fa. Static only.

## Reproduce

From repository root, Python 3.12.3 with Capstone 5.0.7, rustc 1.95.0,
checked-in Cargo.lock and default test profile. No captured execution.

```bash
set -eo pipefail
d=research/work-items/RE-010-node115-schedule-cancel-source
p=$d/market-removal
for q in "$d/cancellation-calls" "$p"; do
    python3 "$q/replay.py" | diff -u "$q/trace.txt" -
    sha256sum -c "$q/MANIFEST.sha256"
done
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
```

## Evidence

The sibling cancellation-calls replay proves call order up to the trailing
call. Its former Rust path only emitted AfterOrders. In
src/action-dispatch/src/accounts/cancellation_calls.rs the new
Destination::cancel_market_orders takes a decoded book and runs handlers
against the selected mutable index. Both APIs share ID snapshotting.
An initial miss bypasses the handler and removal. After a hit even an
empty snapshot reaches removal. A handler can replace the entry or
remove it before the final search. Only the final returned value goes
to cleanup. The tests use synthetic callbacks to distinguish these cases.
They make no claim that a given handler actually replaces an entry.

trace.txt contains .eh_frame extents and ELF VA disassembly. The visits
call removal at 0x23e3608 and 0x23e3ac8 and compare stack +64 and +48
against 2^63 before calling 0x243a250 and 0x243a2c0 respectively.
The complete removal bodies at 0x2dcb040 and 0x2dcc500 use the same
relative offsets. +0x10b searches the deque. +0x1a2 uses stride 112,
+0x1a6 loads value +24. +0x1f5 compares length minus index minus one
to index. Equality chooses the prefix move, with head update +0x365.
+0x36f calls wrap_copy before length commit. On tree equality +0x149
calls 0x26e0140 or 0x26e0540 whose +0x86 decrements length. Both root
and leaf misses reach +0x166. All normal tree paths reconverge at
+0x263, with unsigned length below 32 selecting conversion. The
collectors at 0x234f350 and 0x2361ce0 allocate 112 bytes per row.
The new head is zero. See RE-006-user-remove-4ddf270 for the existing
independent compiled matches and sibling market-user-lookup for search.

## Results and limitations

52 individual last-byte flips across calls, jumps, counts, offsets and
sentinels were rejected by decoded operand checks. tests/market_removal.rs
covers 256 head/key pairs, length boundaries, both routes and callback
mutation. Tests operate on valid decoded collections with unique sorted
keys. None models the absence sentinel. No raw pointer interpretation,
per-order side effects, destructor implementation, unwind identity, or
new compiled match claimed. No registration or gate requested. Next
validate the cleanup field order and size-dependent release calls.

make doctor ran. make verify passed signatures and imports then failed
on ../../../src/exchange/src/perp_trade_limits.rs (working and HEAD
SHA-256 be244ebe4c1052a057481dbea45f6ca9bc51510e9ce848aeb26df9609d1d5b14).
make catalogue-check found stale research/catalogue/components.json.
Both are outside this change.
The offline crate run in tests.log passed 375 tests, including four new cases.
