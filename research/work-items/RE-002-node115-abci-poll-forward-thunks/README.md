# RE-002 · Future::poll forwarding thunks in dyn Future vtables (8 windows)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of independently compiled code only. No captured executable ran.

Dependency code (futures-util `Map` polls behind `dyn Future`), component `foundation`, dependency `vendored-crates`, taken from the destination windows. Not first-party credit. Found on the abci-p01 part list (#3923) by address proximity only.

## What the evidence shows

- Eight uncompared 5-byte .text FDEs are a single `jmp rel32` to the start of a registered futures-util `Map<Fut, F>::poll` window (seven to the inner `future::future::map::Map`, one, 0x2cf1200, to the outer `future::future::Map`). Each address sits in exactly one R_X86_64_RELATIVE slot, and that slot is the first method entry of a dyn Future vtable: the slot 24 bytes before it is a RELATIVE drop pointer, and the two words between read as size and alignment (sizes 32, 40, 112, 120, 344; alignment 8). [offline.log](offline.log) lists each with its vtable.
- rustc 1.95.0 emits exactly this body for a newtype future whose `poll` only projects the pin to its field and polls it: [th.rs](th.rs) builds one (`Outer(Inner)` behind `Pin<Box<dyn Future>>`), and [build.sh](build.sh) compiles it (opt-level 3, overflow checks, PIC, one codegen unit, object output) into `e9 00 00 00 00` with one R_X86_64_PLT32 against `<Inner as Future>::poll` ([bodies.bin](bodies.bin)).
- Several destination labels in the registry are cut short inside the mangled symbol (for example the label of 0x15cfb50 has a `_ZN102_` prefix and stops right after `core..future`). [thunks.py](thunks.py) accepts such a label only when the legacy-mangling length prefix equals the length of `_<head> as core::future::future::Future>` exactly (102 and 97 here). `core::future::Future` has one method, so that component names `poll`.
- Census over every unregistered 5-byte .text FDE: 17 seen, 8 accepted, 8 rejected because the jump target is not a registered Future::poll window, 1 rejected because the jump target is unregistered (0x1715970 -> 0x16d79c0). Numbers are in [records.json](records.json) and [offline.log](offline.log).

## Registration

8 new relocation-qualified windows, 40 B, in research/byte-windows/abci-p01.json (ids `node115-abci-pollfwd-*`). Only the opcode byte is compared raw (8 raw-equal bytes). The displacement is the PLT32 relocation field: its value was decoded from the target and checked to reach the registered destination window. No target value was written into a source body.

## Not shown

- The wrapper types in the node are not identified. The stand-in fixes the code shape only, not which futures-util or application newtype (for example `futures_util::future::Map` around `map::Map`) owns each thunk.
- In a cargo probe of futures-util 0.3.31 with ThinLTO and 16 codegen units, the outer `Map::poll` inlined the inner one (178 B), so the node keeping them apart comes from its codegen-unit partition, which was not reproduced. No log of that probe is committed; it is context, not evidence.
- The destination bodies were compared by their own packets; this packet trusts their registered labels.

## Replay

    bash research/work-items/RE-002-node115-abci-poll-forward-thunks/build.sh work/poll-forward-thunks
    python3 research/work-items/RE-002-node115-abci-poll-forward-thunks/thunks.py build work/poll-forward-thunks/th.o
    python3 research/work-items/RE-002-node115-abci-poll-forward-thunks/thunks.py verify
