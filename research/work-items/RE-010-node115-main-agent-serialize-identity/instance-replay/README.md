# RE-010 · #3914 · MainAgent owned Vec replay

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `4bcc754a839034ddd665f940ac4e2a7910a9d759` with the
[borrowed replay](../../RE-010-node115-agent-serialize-borrowed-identity/instance-replay/README.md).
Static comparison only. Neither ELF was executed.

The call at 0x4149ab8 reaches the 544-byte FDE 0x3be8dd0..0x3be8ff0.
The owned writer tests the serializer flag at +0x1b. Its named path stores
`v` at 0x3be8e75 when time is present and `a` at 0x3be8edc. It calls
0x419a5c0 with the four-byte name `Time` and fills 42 bytes of scratch
from 20 address bytes through RELATIVE slot 0x64e4d08 to 0x2eabb50.

The previous replay rejected changes outside the direct calls. The fresh
probe changed the Time displacement by -32 and the hex GOT displacement
by +512. The raw result is 511/544 vs the prior 512/544. Both have 504/504
equal outside the same ten fields. [Offline output](offline.log) records
the failure, exact FDEs, changed offsets and resolved references.

The fresh post-ThinLTO object supplies information absent from a linked
instruction. In this build:

* +0xb3 references the full anonymous symbol of `Time`. It is undefined
  in codegen unit 0. Unit 1 defines a four-byte object in `.rodata.cst4`.
  The replay requires a unique definition, exact bytes, and the same
  symbol at the resolved address 0xe968 in the linked probe.
* +0xc6 calls the newtype writer at 0x2d540. Two 448-byte functions share
  that address. The PLT32 symbol ends in `5d4efe49a0ebcf30E`, while lookup
  by address alone previously returned the alias ending in `bdb1568a3ee0705eE`.
  Each direct relocation must match a full linked name, VA and size.
* +0x13d is GOTPCREL (9), not inferable from the indirect call opcode.
  The original report's 41 describes its archived mask. Its original
  compiler object is unavailable. The new replay checks the fresh kind
  and the complete GOT reference, including the helper symbol and FDE.

This does not identify the node's original object record types, establish
callee equivalence, or alter any registration. The archived body, report,
negative results and their pins are unchanged.

## Offline checks

From the repository root with Python 3, Rust 1.95.0 and the vendored crates:

```sh
P=research/work-items/RE-010-node115-main-agent-serialize-identity
B=research/work-items/RE-010-node115-agent-serialize-borrowed-identity
(cd "$P" && sha256sum -c MANIFEST.sha256)
python3 -B tests/test_l1_shared_main_agent_serialize_115.py -v
python3 -B "$P/verify.py" --controls
python3 -B "$P/instance-replay/controls.py"
python3 -B "$B/linked-replay/controls.py"
```

The new controls on the recorded build reject ten relocation type changes,
the real same-address alias, missing, corrupted or duplicate literal
definitions, and a changed GOT addend. All 59 prior shared replay controls
remain active.
