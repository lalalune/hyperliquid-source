# RE-002 #3929 · Digest cursor placement in the #115 HMAC consumer

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `5cf3a2fdd3549e75e72e6eb04f23200f0abf33c7`.
Scope is vendored-crates. This packet adds README.md, verify.py, offline.log
and MANIFEST.sha256 only. All addresses are ELF virtual addresses before load bias.

## Finding

The digest window label lists 0.10.7 and 0.11.3. The caller and callee
independently locate the 64-byte eager buffer's cursor at **buffer +64**.
This supports the 0.10.7 / block-buffer 0.10.4 layout and excludes direct
substitution of the 0.11.3 / block-buffer 0.12.2 eager layout here.

| Observation | Consequence |
|---|---|
| At 0x15cb491 the incoming pointer goes to RBX. At 0x15cb538 the caller reads a byte at RBX+0x108 and indexes RBX+0xc8 by it. The below-32 branch at 0x15cb54e reaches the 32-byte append, ORs the position with 32 and stores at +0x108 before calling with RDI = RBX+0x20. | The caller treats +0x108 as a cursor, 64 bytes past its buffer base. |
| At 0x15b4564 reset saves RDI in R14. For the call at 0x15b45e8 it passes R14+0x80, R14+0xa8 and RSP+0x80 in RDI, RSI and RDX. It clears a byte at R14+0xe8 at 0x15b4616. | Relative to the outer receiver the core starts at +0xa0, buffer at +0xc8 and reset byte at +0x108. |
| The finalizer reads a qword at RDI+0x20 and a byte at RSI+0x40. It saves RSI in R15 and clears R15+0x40 at 0x159ec3f. | The inferred block count ends where the buffer begins. Both clears address the byte the outer caller updates. |

Names follow the prior matched builds. The argument interpretation assumes
the observed x86-64 register convention and callee-saved registers. The
vendored sha2 0.10.9 core selects U64 and Eager. Both digest wrappers forward
the buffer kind. The older block-buffer uses a separate u8, whose placement
is established here by machine operands. The newer Eager implementation uses
the last byte at N−1 for both read and write. The comparison holds block size
and kind fixed. The db and L1 precompile trees supply licensed source examples.
Neither tree establishes original node ownership. No unique patch version,
fork, lockfile, or conclusion about other consumers follows. Versions 0.9.0
and 0.11.2 were not independently compared.

## Evidence

The verifier checks the ELF digest, common CIE encoding and three FDE
start/range pairs. It reads the source slices named by
`research/byte-windows/dep-vendored-crates-01.json`, verifies source and
target hashes separately and computes raw differences without masks.
The [prior linked builds](../RE-002-node115-sha2-dispatch-link/) match
348/348 digest and 716/716 reset bytes. These are existing placements.

The [wave 4 caller](../RE-002-node115-zforks-wave4-byte-matches/) matches
1461/1557 bytes. Its 96 differing bytes exactly cover 24 recorded fields.
Predicting only the three PLT32 displacements from reset's independent FDE
using S−4−P at offsets 100, 619 and 1490 gives **1473/1557**.
Calls at 0x15cb4e3, 0x15cb6ea and 0x15cba51 reach 0x15b4550.
Both reset calls at 0x15b45e8 and 0x15b47f8 reach 0x159eb70.
The layout trace uses the first call at each level. The other 21 fields
(84 bytes) still need independent destination evidence. No change to coverage
or acceptance gates. No new build or captured code execution.

After authentication the verifier separately changes the cursor load from
64 to 63 and shifts the first caller's destination by one byte in memory.
The operand checks reject each mutation independently of the file hashes.

## Replay

Tested offline on macOS arm64 with Python 3.12.14, pyelftools 0.33 and
Capstone 5.0.7 in x86-64 mode. The log includes source fingerprints, raw
instruction bytes, comparisons and both control outcomes.

```sh
python3 -B research/work-items/RE-002-node115-local23-digest-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-digest-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-digest-proof && shasum -a 256 -c MANIFEST.sha256)
```
