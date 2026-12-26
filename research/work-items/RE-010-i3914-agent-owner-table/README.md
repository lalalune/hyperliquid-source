# RE-010 #3914 · Named agent cap and nonce comparisons

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Component `l1-shared`. The question is whether all
three 20-byte owners exempted at 0x3be761e are the same, in order,
as the three inline comparisons at 0x4228356.

## Evidence

Two clean Rust 1.95.0 builds of the existing
[named approval probe](../RE-010-node115-agent-named-approve-partial/probe/)
produce the same 60-byte static and [144-byte unplaced block](comparisons.bin).
The address literals in that probe were recovered from #115. The second
reader provides a separate test of their values and ordering.

| Agent table | Nonce bytes 0–15 | Nonce bytes 16–19, zero padded to 16 |
| --- | --- | --- |
| 0x7c936d | 0x450a10 | 0x456880 |
| 0x7c9381 | 0x456c20 | 0x4524e0 |
| 0x7c9395 | 0x451950 | 0x4513e0 |

The verifier checks the full size of the compiler symbol and the six
R_X86_64_PC32 relocations into it. After placement, all three equality
branches reach the append path. Their rel8 values each differ by three
because the intervening cap comparison has disp32 in the probe and
disp8 in the node. This is checked separately before comparing the block.
The nonce reader loads a zero-extended dword, so all twelve padding bytes
of each tail must be zero for the comparison mask to equal 0xffff.

Only the 60 bytes of the static array enter the data registry. Neither
reader, the nonce constants nor any branch displacement receives new
code or data credit. The 1,898-byte approval probe still differs from
the 1,942-byte function at 0x3be7200. Original stack and scheduling
differences remain open. This result does not establish why the same
three keys appear in both policies.

## Offline replay

Run `python3 -B research/work-items/RE-010-i3914-agent-owner-table/verify.py --rebuild`
from the repository root with pyelftools and Cargo 1.95.0. Compare stdout
to [records.json](records.json). Omit the flag to check the committed
objects and all 75 negative controls without rebuilding. Controls change
each table byte, each of twelve RIP displacements and each of three
append branches individually.

Run `cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --test agent_tracker_emulation_115`.
The test exercises fourth-agent admission for all 19 expanded-window
keys and 60 one-byte changes to exempt keys. It checks both map sizes
after admission or refusal. See [offline.log](offline.log).
