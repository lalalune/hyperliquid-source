# RE-002 #3929 · PHF opcode lookup and the EXCHANGE overflow branch

Component `vendored-crates`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `222005b74705fb0168d685e548a49d5494a5edfb`.
The shared checkout advanced to `09bf261800fdc7f994a4165cc7a2968f48cd5aab`
during analysis. Git reported no changes to the six vendor directories or node inputs between those revisions.
Scope is confined to this packet's verifier, host probe, log, README and manifest.

## Source-side identity

Under `src/node115-db/vendor`, the MIT package `phf-0.13.1/Cargo.toml`
is an independent build input. In `revm-bytecode-41.0.0`, the optional
`parse` feature enables phf 0.13 with macros and paste. The declaration
in `src/opcode.rs` supplies both numeric constants and the keys of
`NAME_TO_OPCODE`. In `src/opcode/parse.rs`, OpCode::parse uses
`NAME_TO_OPCODE.get(s).copied()`. In `phf-0.13.1/src/map.rs`,
get_entry compares the selected entry's borrowed key to the input.

The host probe uses the real generator and Map lookup with the 154 declared
names in order and u8 payloads in place of OpCode. It bypasses macro expansion.
All 154 returned their declared bytes. EXCHANGE and EXCHANGE307 both select
entry 79, but only EXCHANGE returns 0xe8. The entire ELF lacks the literal
EXCHANGE required by this intact string map. This leaves build-only use,
optimization, other maps and other versions open. No PHF runtime call or
target Cargo edge is established. The numeric value bridges the two tests.

## Target observations

The tables identified in `RE-011-node115-opcode-tables` and the signed
decode in `RE-011-stack-control-flow-115` are prior evidence. The new
binding follows the cold edge in all three bodies to its source location
and helper, and checks if the edge is possible. All addresses are ELF VAs.

| Slot VA for 0xe8 | Handler | Location argument | Indirect call |
|---|---|---|---|
| 0x6441950, 0x6442640 | 0x2997120 | 0x6443850 | 0x29971d8 |
| 0x6486638, 0x64873a0 | 0x4333570 | 0x6486ab0 | 0x4333628 |
| 0x649f5e0 | 0x50b5f00 | 0x64a0e38 | 0x50b5fb8 |

The verifier reads PC-relative FDE starts and ranges using the shared CIE
at 0xca6ed8. Each body spans 190 bytes. Direct comparison against the first
body finds exactly eight differing bytes per other copy, all in the LEA and
CALL displacements. The log gives raw hashes and offsets without normalization.
The three RDI records exhaust the R_X86_64_RELATIVE references to 0x43094e.
Each contains length 80 and line/column 100/51 for the path ending in
`revm-interpreter/src/instructions/stack.rs`. Each call uses 0x64df848,
relocated to 0x1681e40. That helper moves RDI to RDX, loads the subtraction
overflow message and ESI=0x43, then calls via 0x64df6b8 to 0x1680e80.

Assume entry through the handler start and a passing spec gate. After the
signed byte test, let h and l be the high and low nibbles of the immediate
XOR 0x8f. The unsigned branch at +0x4c requires l+1 <= h when h < l,
or 29-h <= l otherwise. Only the second case can hold, and the signed
gate excludes every such byte. Exhaustive enumeration gives 0/210 admitted
bytes reaching +0xb0. Changing the compare immediate at +0x1b from 0x52 to
0x71 in a private copy makes 0x70 reach the cold block (1/241), violating
the invariant. This is static branch analysis, with no target execution.

## Replay from the repository root

Python 3.12.14, pyelftools 0.33, Capstone 5.0.7 x86-64 detail mode and
rustc 1.95.0 on macOS arm64. Sequential native rlibs with no feature flags,
no Cargo resolution. Only the independent probe runs in temporary work space.
The source stamp hashes concatenated relative path bytes and binary SHA-256
digests in verifier order. The manifest covers the log and probe.

```sh
p=research/work-items/RE-002-node115-local23-phf-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

No compiled node comparison, progress gate or exact release attribution.
The next question is whether a separate consumer retains a PHF entry slice
and a corresponding lookup caller.
