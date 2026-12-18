# RE-011 #3918 | Two fields reached from the Reth115 transaction writers

Linux x86-64 node #115 artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e1809c5c0c with tx-collect, reth-inner and reth-payload. Component
evm, with the shared byte field allocated to foundation / vendored-crates
as for 0x233a820. How do access lists and input bytes propagate a
writer failure? Can the two internal helpers be reproduced through
their tail transfers and unwind paths?

## Evidence

All addresses are ELF VAs. See census.json for extents, E8 scan,
call sites, FDE programs, object symbols, literal bytes and bindings.

* The four typed payloads call [0x44f7bb0,0x44f7c1b). The EIP-1559
  call at 0x44ed521 passes the field at +0x78. With writer byte +11 set,
  the helper writes accessList (0x7d09af) via 0x41c6110. Failure
  returns the 1<<63 tag and two payload words. Otherwise the tail
  jump at 0x44f7bfb goes to 0x41a3070 with AccessList (0x7ca600).
  The 107-byte object hash also occurs in the independent family A
  comparison at 0x233a0e0. These are separate target extents with
  different key writer and newtype destinations. The latter already has an owner
  in 8e5fc0004b. Only 0x44f76c0 is registered here.
* All five payloads and the destination call at 0x44daf08 call
  [0x44f76c0,0x44f77ba). The named flag guards the supplied key. On
  success or omission, writer +10 selects a text or binary branch.
  Both load pointer and length at +8 and +16. Zero selects the E9
  at 0x44f7754 to 0x4199e30. Nonzero calls 0x4592490 then 0x41c6110.
  The former is identified as const_hex::encode_inner in
  RE-011-i3924-eth-rpc-json-writers. Nonzero capacity leads to
  _rjem_sdallocx through GOT 0x64df4a0 (RELATIVE 0x635de30),
  both on ordinary return and in cleanup at 0x44f779a. The latter
  resumes via 0x63f0a50, PLT slot 0x64ee178. The object LSDA's
  20 bytes agree with the target, including the landing pad offset.

## Implementation and comparison

Independent MIT Rust in wire.rs with the reth-inner locked build inputs.
The compilation root keeps the functions internal. Its sequence of
calls makes no claim about field order. The atomic state word models
possible interior mutation, as in the Bytes harness. Its identity and
offset are inferred. A plain word allows LLVM to promote the slice into
two arguments, retaining 250 bytes but changing 150 unmasked bytes.

| FDE start | Raw equal | Equal outside relocations | PC32 | PLT32 | GOTPCREL |
|---|---:|---:|---:|---:|---:|
| 0x44f7bb0 | 91/107 | 91/91 | 2 | 2 | 0 |
| 0x44f76c0 | 223/250 | 222/222 | 0 | 5 | 2 |

Two relocation-qualified STT_FUNC matches, zero raw-equal functions.
Only four-byte object relocations with addend -4 are masked.
The 56- and 72-byte FDEs match outside CIE and initial PC references
and the latter LSDA pointer. bodies.bin holds unmodified object text.
offline.log retains short, long, opcode and relocation controls for both.
Changing the newtype text to AccessLost preserves nonrelocation bytes
and fails the literal comparison.

## Reproduce

From root on Linux x86-64, Python 3.12, pyelftools 0.33 and rustc 1.95.0.
census.py uses the parent compile_writer with opt-level 3, ThinLTO,
16 codegen units, overflow checks and object-only emission. Both
locked dependency builds are offline. No node or visor execution.

```sh
D=research/work-items/RE-011-evm-reth-fields-44f76c0
objdump -d -Mintel --start-address=0x44f7bb0 --stop-address=0x44f7c1b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x44f76c0 --stop-address=0x44f77ba artifacts/node/115/hl-node
python3 -B "$D/census.py"
(cd "$D" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```

Regenerate via --write --register and make catalogue. The wrappers
model external call boundaries. No final placement, complete CIE,
allocator implementation, vtable, integrated behavior or gate claim.
Next compare the transaction sequence at 0x41933b0 with the real element writer.
