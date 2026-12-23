# RE-002 #11387 · Which Tokio feature combinations reproduce NotifyGuard?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base fddb0350a7beaf9721c02a840826c5b7acad70a0. Non-UI static analysis.

## Evidence

The [signal cleanup](../tokio-notify-drops/README.md) caller was 22 bytes
short. The [scheduler comparison](../../RE-002-node115-tokio-scheduler-link/README.md)
already places this FDE. Here the same Unix signal probe, allocator,
Cargo resolution and compiler options are held fixed. The eight subsets
of fs, process and io-std plus full give two distinct objects across
two clean builds per configuration. The [parent table](../README.md)
already finds fs and process. This test connects their combination to
code generation and leaves io-std and full undecided.

| Added to signal build | Object bytes | Raw equal | Placed equal |
|---|---:|---:|---:|
| none, fs, process, io-std, fs + io-std, process + io-std | 1064 | unequal extent | unplaced |
| fs + process, fs + process + io-std, full | 1086 | 1010 | 1086 |

[Offline records](offline.log) preserve feature fingerprints, complete
compiler sections, target bytes, relocations, exception tables and linked
edges. Addresses are ELF VAs with exclusive ends. The incoming BigNotify
call at 0x5cfcc86 reaches 0x5ce57c0..0x5ce5bfe through 0x64e01e8.
The shorter objects carry one local direct NotifyWaitersList drop at
field +1000. The longer ones name the Drop implementation through GOT
fields +708 and +1022. The corresponding target calls at 0x5ce5a82 and
0x5ce5bbc both reach 0x5ce6860. At 0x5ce5a7b the first path clears ebp
and passes rsp+56. The second call sits in cleanup. The 112 bytes of
exception data at 0x403110 agree. The five cleanup edges plus BigNotify
entry and mutex call are checked in each matching linked probe.

All 26 fields use S+A-P without masks. Both endpoints, each field and
an exception byte reject flips. Six PC-relative location descriptors
agree on source suffix, line and column after following both images'
RELATIVE records. These are util/linked_list.rs 385:61, 403:73, 367:42,
util/wake_list.rs 35:9, 36:9 and sync/notify.rs 463:5. Path prefixes
and lengths differ. The log retains complete path hashes.
Placement is conditional on the listed slots and destinations.

All nine configurations retain the same 1709-byte parking_lot 0.12.3
RawMutex lock_slow object. The call at 0x5ce59d5 goes through 0x64e01f8
to 0x5bb59d0..0x5bb606d (1693 bytes). The object uses two GOTTPOFF
references at +50 and +185. The target saves edx in ebp before the
first pointer spill. This mismatch extends beyond address placement.
Raw bodies are retained once. No truncation or aligned credit.

## Reproduce

Use the [signal pair](../tokio-signal-pair/README.md) archive and FDE
index. From the checkout root use fresh output directories under work.
The prior offline build adds only signal-hook-registry 1.4.2 to a
temporary hl-node graph. The temporary second Tokio declaration varies
its features. The workspace lock hash is identical in all 18 builds.
Tokio 1.53.1 remains MIT. No vendor changes or new runtime dependencies.
Rust 1.95.0 release, ThinLTO, 16 codegen units, overflow checks, system
allocator. The programs are linked only. No capture or probe executes.

```sh
set -e
d=research/work-items/RE-002-i11387-crate-version-table/tokio-notify-features
for n in a b; do
  python3 -uB "$d/build.py" work/shr11387.crate work/g$n >work/g$n.log
  python3 -uB "$d/build.py" work/shr11387.crate work/g$n additional >work/ge$n.log
  python3 -uB "$d/compare.py" work/shr11387.crate work/g$n >work/gcmp$n
  sed -i "s/^relocations $/relocations/" work/gcmp$n
  cat work/g$n.log work/ge$n.log work/gcmp$n >work/gjoined$n
done
for f in "$d/offline.log" work/gjoineda work/gjoinedb; do
  grep -E '^(candidate |mutex |placed equal|exception |matched |target |object |workspace lock|variant )' "$f" | cut -d' ' -f1-4 | sha256sum
done
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

All three summary hashes are
`2f9e8a4de33914b33f9b3e6d526c7ae5f0583351845cd9090202511cd689c52d`.
Symbol suffixes and linked VAs can vary. An exploratory manifest edit
hit the inherited feature anchor assertion before compilation. The
retained builds preserve that anchor. Shared verification on the base
reports a perp_trade_limits.rs digest mismatch.

## Limits

This feature interaction is specific to this graph and code generation.
It does not identify a unique Tokio release or prove the original build
used full. Dynamic waker destinations and panic helpers remain open.
Keep as alternate evidence for node115-rust-vendor-w6-vendored-crates-5ce57c0
and a negative control for node115-timed-acquire-5bb59d0. No new coverage
or gate. Next vary the parking_lot_core TLS compilation context against
the timed-acquire build while holding Tokio features fixed.
