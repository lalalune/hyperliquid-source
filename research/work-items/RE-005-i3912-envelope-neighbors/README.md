# RE-005 #3912 · Which bytes identify the sender of the mempool envelope?

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `3ec973d625a1aced38545d4d46000651ed099323`.
Scope is the complete indexed FDE [0x36ac200, 0x36ac41c). All addresses are VAs.
This is one static object comparison. The full module and linked ELF remain open.

## Evidence

The [native disassembly](prefix.asm) and [machine checks](records.json)
bind the FDE at 0xe01658 to the .eh_frame_hdr entry and CIE at 0xca6ed8.
Caller 0x2af8be0 passes pointer and length from +24 and +32 at 0x2af90c7
via slot 0x64e7518, then tests the returned word for 418. An input of
134 bytes or fewer produces 138 before any helper runs. On the longer path,
the compiler and node both materialize tag 139 and drop the unused error
through 0x38f6320. Two groups of four big-endian words and the final byte
come from the 65-byte suffix. The update length is N − 65. The surrounding
Keccak state, update and finalize calls are consistent with Keccak-256.

| Call offset | Resolved callee | Input or role |
| --- | --- | --- |
| +0x40 | 0x38f6320 | Drop temporary error |
| +0x152 | 0x5cda910 | Update unsigned prefix |
| +0x16b | imported memcpy | Copy state |
| +0x17c | 0x5cdad40 | Finalize |
| +0x1aa | 0x1536a90 | External recovery boundary |

The callee's failure word maps to 126 with an eight-byte payload at +8.
Success copies 20 bytes into +2 and writes 418. The role names and
`Result<H160, Error>` are source-level inferences. [prefix.rs](prefix.rs)
keeps recovery external. No node, helper, key, or chain operation runs.
This packet checks destinations and their FDE starts where local. Helper
body identities, the complete error schema and downstream interpretations
remain outside the comparison.

## Source and results

The original MIT error shape comes from
[the drop-glue candidate](../RE-005-node115-error-drop-glue/candidate/src/tags.rs).
The generator substitutes a never-constructed six-u128 size and alignment
witness for arm zero. This yields a 112-byte, 16-aligned type containing
418 arm labels. No semantic claim is made about that witness. Using the
smaller shape missed the return stores. An early plain conversion produced
537 bytes. Omitting the drop-glue retention root produced 503 bytes and only
four call relocations. Both failed the 540-byte boundary. The final build
retains the shared drop function through its address and explicitly maps the
external error to arm 126. No instruction bytes or call placements are supplied.

Two fresh Rust builds produced the same [complete object](prefix.elf.hex).
All **520 of 520 fixed bytes** agree. **521 of 540 raw bytes** agree.
The only excluded fields are five four-byte compiler RELAs at offsets
65, 340, 365, 382 and 428. The fields are zero in the unlinked function.
The verifier checks each symbol, opcode, addend, direct address or GOT
slot and destination against the target. Every differing offset is retained.
The plain zR CIE, CFI and extent agree after independently validating the
FDE's CIE and start references. Neither side has a personality or LSDA here.

## Reproduce

Run from the repository root with Rust 1.95.0 for x86_64-unknown-linux-gnu,
the locked dependencies in an offline Cargo cache, GNU objdump 2.42 and
Python 3.12.3. The reuse of two existing locked crate graphs preserves
the vendored rmp-serde and serde versions used by the shared error type.
`build.sh` uses a no-op linker for ThinLTO and retains native objects in
ignored work/envnb. It needs no target bytes. Only the later verification
steps read the digest-checked node.

```sh
P=research/work-items/RE-005-i3912-envelope-neighbors
(cd "$P" && sha256sum -c MANIFEST.sha256)
bash "$P/build.sh"
python3 -B "$P/verify.py"
python3 -B -m unittest discover -s tests -p test_action_wire_envelope_neighbors_115.py -v
python3 -B "$P/propose.py"
objdump -Mintel -d --start-address=0x36ac200 --stop-address=0x36ac41c artifacts/node/115/hl-node
```

The [offline run](offline.log) includes the two object hashes, measured
differences, corruption controls and isolated byte-progress totals.
The focused test changes the lower bound, endian conversion, suffix load,
return tag, RELA values and addends, call operands, imported symbol,
frame ownership, unwind program and extent. The proposal is written only
to ignored `work/candidate-helper.json`. The shared registry is untouched.
