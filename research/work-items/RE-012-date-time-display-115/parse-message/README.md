# RE-001 #3906 Foundation tagged timestamp and owned error data

Linux x86-64 #115 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
base d08bc17e947ed98d7886654ff596e6e9244c1cd5. Independent MIT Rust in
src/node115-date-time-display/src/parse_message.rs. Display text retains
Chrono 0.4.38 terms in src/node115-base/vendor/chrono-0.4.38/LICENSE.txt.

## Evidence

Change types: non-ui

Proof of change: fixed-items stops at an opaque error callback. This sibling
connects the same reader to an owned string and the 32-byte output variant.
Both handlers select identical literals for all seven valid discriminants.

Runtime logs: [offline.log](offline.log) gives toolchain, FDEs, instructions,
table bytes and literal VA, length and hex. Text file offset is VA minus
4096, literal offsets equal VA. At 0x157112f and 0x1571159 the same items
and constructor as fixed-items are called. Success writes tag 9 and the
stamp at +4. Error 0x15711a8 calls 0x14a96c0. Signed table displacements
at 0x45d8cc and 0x468764 select a length and RIP-relative address per arm
in 0x14a96c0 and 0x15b1080 respectively. The first handler starts from
capacity zero. With element size one, 0x14cac50 selects max(8,length)
and stores the capacity at 0x14cacc3. Every message exceeds eight bytes.
Slot 0x64df508 resolves to memcpy. Stores at 0x14a97a0..0x14a97ab commit
capacity, pointer and length at +8,+16,+24 and tag 6 at +0. The Rust
snapshot exposes address bits for observation and returns the String
separately to retain ownership. The second handler's boxed result remains
opaque. Allocation failure, unwinding and original calling ABI stay open.

## Reproduce

Follow fixed-items/README.md including the detached locked Chrono setup
at 032dcdc728070efc9ea050cee973f3eaa17ff1e7. From root with the same
variables (s ends in /src), run only local Rust and static reads.

```bash
d=$p/parse-message
python3 "$d/compare.py" | diff - "$d/comparison.json"
cp -r "$d" "$b/$p/"
cp "$s/parse_message.rs" "$b/$s/"
(cd "$b" && python3 "$d/replay.py") | diff - "$d/offline.log"
```

Test results: All 251062 full snapshots agree with local Chrono and
target-derived stores, checking unused poison bytes, allocation pointer
against its live owner and contents against the ELF. All seven message
arms also passed directly, including kinds 1, 2 and 6 absent from text
cases. Swapped dispatch destinations and flipped bytes detected.

[comparison.json](comparison.json) records rustc 1.95.0 edition 2024
-O -C overflow-checks=yes repeated object equality and section relocations.
Resolving the seven compiler pointer relocations and length words yields
206/206 identical literal bytes, no masks. These are dependency data.
The compiler uses lookup tables instead of target branches. Adapter
251 vs 361 bytes and message helper 140 vs 310 are extent mismatches.
No aligned code comparison, window registration or gate requested.
Next trace the owned word returned through the indirect call at 0x15b1162.
