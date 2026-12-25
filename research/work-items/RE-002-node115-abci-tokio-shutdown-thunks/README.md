# RE-002 · tokio task::raw::shutdown vtable thunks (follow-up, 16 windows)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of compiled code only. No captured executable ran.

Dependency code (tokio 1.53.1), component `foundation`, dependency `vendored-crates`. Not first-party credit. Found on the abci-p01 part list (#3923) by address proximity only.

## Observations

- [RE-002-i3929-tokio-raw-vtable-thunks](../RE-002-i3929-tokio-raw-vtable-thunks/README.md) compiled tokio's `task::raw::shutdown` with rustc 1.95.0 ThinLTO into the 5-byte body `e9 00 00 00 00` with one R_X86_64_PLT32 to `Harness<T, S>::shutdown`, and committed that body in its bodies.bin. This packet reuses that compiled body; it builds nothing new.
- That packet required the destination window's label to name a mangled symbol. Sixteen 5-byte `e9` FDEs jump to windows registered later by RE-001-node115-foundation-tokio-cell-variants, whose labels name `tokio::runtime::task::harness::Harness<T, S>::shutdown` in demangled form, so the earlier rule could not read them.
- For each of the sixteen, exactly one R_X86_64_RELATIVE relocation points at the thunk, at slot 6 of a tokio task Vtable with RELATIVE pointers in slots 0..6 and none in 7..9 (the earlier packet's `check_vtable`). Slot 6 is `shutdown`.
- Census over all unregistered 5-byte `e9` FDEs in .text (both halves): 217 seen, 196 rejected (destination is not a Harness shutdown window), 5 rejected (destination unregistered), 16 accepted. All numbers are in [offline.log](offline.log) and [census.json](census.json).

## Registration

16 new relocation-qualified windows, 80 B, in research/byte-windows/abci-p01.json (ids `node115-abci-trt2-*`). Only the opcode byte is compared raw (16 raw-equal bytes); the displacement is the PLT32 relocation field, whose value in the target was decoded and checked to reach the registered Harness window. No target value was written into a source body.

## Not shown

- The task types `T`, `S` are not identified; they are the same unknown as for the destination windows, whose own labels name layout-equivalent representatives.
- The destination bodies were compared by their own packet; this packet trusts their registered labels.
- The other 5-byte thunks on the part list (tokio raw poll/try_read_output with unregistered destinations, futures Map poll forwarders) are not handled here.

## Replay

    python3 research/work-items/RE-002-node115-abci-tokio-shutdown-thunks/census.py --build
    python3 research/work-items/RE-002-node115-abci-tokio-shutdown-thunks/census.py
    (cd research/work-items/RE-002-node115-abci-tokio-shutdown-thunks && python3 register.py)

Windows of this packet are excluded from its own census, so `--build` gives the same census.json after registration.
