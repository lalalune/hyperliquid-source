# RE-002 · tokio task::raw::poll / try_read_output vtable thunks (follow-up, 4 windows)

Linux x86-64 node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static analysis of the target and of compiled code only. No captured executable ran.

Dependency code (tokio 1.53.1), component `foundation`, dependency `vendored-crates`. Not first-party credit. Found on the abci-p01 part list (#3923) by address proximity only.

## Observations

- [RE-002-i3929-tokio-raw-vtable-thunks](../RE-002-i3929-tokio-raw-vtable-thunks/README.md) compiled tokio's `task::raw::poll` and `task::raw::try_read_output` with rustc 1.95.0 ThinLTO into the 5-byte body `e9 00 00 00 00` with one R_X86_64_PLT32 to `Harness<T, S>::poll` / `Harness<T, S>::try_read_output`, and committed those bodies in its bodies.bin. This packet reuses them; it builds nothing new.
- Four 5-byte `e9` FDEs (0x15e2680, 0x15e2790, 0x15e33a0, 0x15e34b0) jump to windows registered later by the i3929 p01tc packet, whose labels name mangled `Harness$LT$T$C$S$GT$4poll` / `15try_read_output` symbols. That earlier census ran before those destinations were registered.
- Each sits at the expected slot of a tokio task Vtable: one R_X86_64_RELATIVE relocation at vtable slot 0 (poll) or slot 3 (try_read_output), RELATIVE pointers in slots 0..6 and none in 7..9 (the earlier packet's `check_vtable`). Two vtables, 0x6402500 and 0x64022d0, each own one poll and one try_read_output thunk here.
- Census over unregistered 5-byte `e9` FDEs in .text (windows of the earlier packet count as occupied): 21 seen, 16 rejected (destination is not a Harness poll/try_read_output window), 1 rejected (destination unregistered), 4 accepted. Numbers are in [offline.log](offline.log) and [census.json](census.json).

## Registration

4 new relocation-qualified windows, 20 B, in research/byte-windows/abci-p01.json (ids `node115-abci-trt3-*`). Only the opcode byte is compared raw (4 raw-equal bytes); the displacement is the PLT32 relocation field, whose value in the target was decoded and checked to reach the registered Harness window. No target value was written into a source body.

## Not shown

- The task types `T`, `S` are not identified; the destination windows' own packet names them.
- The destination bodies were compared by their own packet; this packet trusts their registered labels.

## Replay

    python3 research/work-items/RE-002-node115-abci-tokio-poll-read-thunks/census.py --build
    python3 research/work-items/RE-002-node115-abci-tokio-poll-read-thunks/census.py
    (cd research/work-items/RE-002-node115-abci-tokio-poll-read-thunks && python3 register.py)
