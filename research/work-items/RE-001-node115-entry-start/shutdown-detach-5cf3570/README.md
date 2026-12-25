# RE-001 #3929 · Who owns the moved handle if shutdown unwinds?

Foundation / node-runtime, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base c6e07862d1299fbc680c3e6fd850a694e7ae4468.

## Replay at repository root

```sh
p=research/work-items/RE-001-node115-entry-start/shutdown-detach-5cf3570
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" > work/detach.log && cmp work/detach.log "$p/offline.txt"
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, GNU readelf 2.42.
Two rustc 1.95.0 --edition=2021 --crate-type=cdylib -O --emit=obj
detach.rs builds plus rustc --edition=2021 --test detach.rs with
--test-threads=1. Only synthetic tests run. No Cargo dependencies.

## Evidence

driver-pair-5cf8640 stopped at shutdown. Its full replay binds the
builder to the call. In ELF VA [0x5cf3fe0,0x5cf4536), the first
shutdown marks driver+196 and drops the optional +152 sender.
The final decrement calls through 0x64ecb90 to 0x5ce8a90. Normal
and exceptional returns clear the slot. The latter goes directly
to lock cleanup at 0x5cf449e, before the thread move.

The next three words move from +160 to rsp+16 and the original
first word becomes null. The wait at 0x5cf414e takes pool+8.
True selects join at 0x5cf4186 for a present handle. False takes
inline detach after map cleanup. A wait exception reaches 0x5cf446b
with BL set, clears the map, then tests the saved first word before
calling 0x5cf3570. The earlier join also shares this pad but clears
EBX before consuming the saved handle, skipping a second detach.

## Comparison and limits

The earlier optional Thread model loads the first pointer before
detach. Direct reuse in the moved case gave the wrong load order.
detach.rs reuses its count and packet logic but reads the first
pointer after detach, matching [0x5cf3570,0x5cf35e1). First release
failure still drops the packet via 0x5cf35b9 (inline 0x5cf442b).
offline.txt records 95/113 raw, 113/113 placed, six GOTPCREL/PLT32
bindings, zero masks, LSDA 28/28 and 141 single-bit controls.
18 moved and seven optional cases check shared and last counts,
ignored detach errors and injected first-release unwind.

Assume valid live handles, exclusive move and no double panic.
Names inferred from registered dependency labels. No native callbacks
executed. Shutdown itself is traced only. Existing rsc registration
covers detach. No new registration or gate requested. Base make doctor
and make verify passed. make catalogue-check reported stale
research/catalogue/components.json before edits. Next compare packet
release at 0x5ce8390 with the fields consumed by join.
