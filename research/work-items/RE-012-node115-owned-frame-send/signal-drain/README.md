# RE-012 #3911 | What consumes a TCP driver's token-one flag?

Transport, Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 887cac4790bfc084fb5a36d340a7e1a553062a23. Independent Rust in
src/node115-owned-frame-send/lib.rs and tests/signal.rs, lock unchanged.

## Reproduce

From repo root on Linux with Python, Capstone, rustc 1.95.0 and GNU readelf
run bash research/work-items/RE-012-node115-owned-frame-send/signal-drain/run.sh
then make verify catalogue-check. Only offline Rust and static analysis run.
Versions and hashes in tests.log and static.log. before.log captures cargo
+1.95.0 test --manifest-path src/node115-owned-frame-send/Cargo.toml
--offline --locked --test signal with new tests on base. catalogue.log
records base verify success and unrelated stale shared byte-coverage.json.

## Evidence and implementation

Previously the sticky byte had no consumer. Three callers at 0x5ce01b0,
0x5ce08a3 and 0x5cfdfdb pass the same driver to turn then 0x5ce7380
before the hook at 0x5cee650. static.log includes caller slices, full
consumer and error classifier FDEs, relocation rows and both jump tables.
Addresses are ELF VAs. Text file offsets subtract 4096, rodata offsets
equal VA. Even a normal interrupted return enters the flag check.

The consumer clears +28 before testing the old byte and drains fd +40 via
recv with 128 bytes and zero flags. Positive reads loop, EOF diagnoses,
-1 calls __errno_location. Error tag 2 resolves via 0x94d074 to 0x5ce6e0a.
The 122 signed relative entries at 0x94d084 return kind 13 only for errno
11. Only that kind reaches the registry. A first comparator assumed all
leaf returns used MOV. 0x5ce6e80 instead clears EAX via XOR, now handled.
Each 32-byte entry exchanges byte +8 with zero before checking the pointed
word +320. Both lock paths add two to +312 before notification through
0x64ecba8 to 0x5cfcc50 with pointer +16. Subscription and version names
are inferred. SignalSlot models initialized, uncontended logical state.

## Results and limits

248/248 comparisons over EOF and errno 1..123 in both profiles. Three
corruptions reduce agreement. Mixed batch tests cover writer publication
before recv, frame completion, repeat signals, version wrap, unsubscribed
clearing and pending bits raised during notification. 35 tests per profile,
strict Clippy, allocator probes and previous comparisons pass.

Failures expose diagnostic edges without panic or unwinding. No actual
socket calls, global initialization, contention, native layout or notifier
internals. Existing dependency registrations only. No compiled comparison,
masks or completion gate. Next trace 0x5cee650 after signal processing
and determine how it changes the next park.
