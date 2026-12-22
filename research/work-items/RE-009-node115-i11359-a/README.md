# RE-009 #11359 · Local ABCI state array admission on restart

Linux x86-64 #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Inspected bf0aa906413e5f939677e90712503e713629347f and replayed after sync to
fb70a31a1abb64d7b659372828a5ff54f225d06f. Component abci / storage.

Does an incorrect MessagePack sequence count prevent child decoding, and
what is checked before forwarding the decoded height to checkpoint discovery?

The supplied lalalune #11359 acceptance question remains valid. The sample
leaf description is stale per RE-009-i11359-local-root-samples and
src/hl-node/src/engine.rs compute_state_root (blocks, EVM KVS and optional
ledgers). The local checkpoint and sync limitations in src/hl-node/README.md
still preclude the requested native replay comparison. No hosting query.

## Observations

RE-009-i11358-checkpoint-scan-callers identifies the local reader and
exact-height consumers. RE-008-simulate-panic-source-115 identifies the
shared child call and exchange key. RE-009-i3923-state-rmp-result covers
unwind ownership. This packet adds the normal array count, cursor, child
failure precedence and forwarding rules for the local reader.

* 0x26a3892 initializes marker state 1 and 0x26a3897 sets depth 32.
  Call 0x26a38aa enters 0x1b44f30. Empty input returns tag 0.
  0x90 through 0x9f supply the low nibble. Signed offsets at
  0x57834c + 4 times marker select 0x1b45a0e and 0x1b459c0 for dc and dd.
  The rotate and byte swap read big-endian counts. A short count advances
  to end and returns tag 1 at 0x1b45a5c.
* 0x1b45858 decrements depth. Zero count takes 0x1b45ebc through
  0x17fbb40 to 0x18be19d (tag 6). Positive counts call 0x199ce60 once
  at 0x1b4587b. On discriminator 2 with inner tag unequal to 9,
  0x1b458fa forwards that tag before the count comparison.
* After child success, 0x1b45af4 compares EBP with 1. Inequality writes
  tag 4 and word value 1 at result +4, then calls 0x18a1190, which calls
  0x18802e0 and passes size 0x27a8 to the release slot. Equality stores
  the pointer and tag 9. Both paths rejoin at 0x1b45bd0.
* At 0x26a38af tag 9 leads to status zero without another cursor-length
  check. Other tags take the conversion call at 0x26a38e6 and status 1.
  The caller at 0x2cc1249 branches on the low bit. Zero reaches
  0x2cc15ba and supplies the returned object's +40 word to 0x25d3f20.

## Reconstruction and limits

state.rs implements this array arm with a borrowed cursor. Exchange and the
height-based checkpoint continuation are injected. The value 1 on excess is
interpreted as consumed count. The probe substitutes one token X and a
height above u32 for a successful child, or injects child error 6 without
consuming bytes. It counts releases including normal destruction after the
continuation. OtherArm only reports dispatch outside this parser.
The trailing-byte observation applies at this reader boundary, conditional
on child success. Map/bin decoding, actual Exchange content, allocation
failure, unwind, subsequent scan outcomes, real checkpoint replay and
recorded root comparison remain open. No machine-code match or registry row.

## Offline replay

From repository root with work/index/node-115-fde.tsv present, use

```sh
sh research/work-items/RE-009-node115-i11359-a/replay.sh
```

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc +1.95.0
(59807616e), GNU objdump 2.42 for initial inspection. The script runs
python3 -B on replay.py and rustc +1.95.0 --edition=2024 on probe.rs.
It checks indexed extents, disassembles six complete FDEs, records selected
instructions and resolves both table destinations. Python constructs headers
independently with struct.pack and uses decoded immediates and manually
traced branches for expected outcomes. The log compares each Rust result,
including every truncated extended header length, swapped count cases,
maximum count, child failure and suffix controls. No captured code runs.
Initial make doctor completed. make verify stopped at the existing
tools/elf_index.py packet digest mismatch after artifact and import checks.
