# RE-011 #3918 | Pretty JSON destination chain ID at 0x44caa00

Component evm, Linux x86-64 node #115. Input artifacts/node/115/hl-node
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static analysis and new MIT Rust probe against repository base a9d659d559.
Can one compiled newtype writer reproduce the decimal field of
SendToEvmData and the edge from an existing map entry?

## Evidence

Addresses are ELF virtual addresses, ends exclusive. The optional payload
path in 0x4658b00 tests the first word at 0x4658b3e, calls 0x44daad0
at 0x4658b4a on the present path and writes null on the absent path.
In 0x44daad0, the LEA at 0x44dab87 points to the 20 bytes
destination_chain_id at 0x7d067d. After the key call at 0x44dab96,
0x44daba5 forms a pointer to input +0x50. The writer appends colon
and space and calls 0x44caa00 at 0x44dabda. A second call to the
same address is at 0x466e145. The verifier decodes from each enclosing
FDE start. These sites establish use, without claiming exclusive use.

The callee reads a pointer from rsi and a 32-bit value from rdi.
At 0x44caa16 it compares against 10000. Four-digit groups use the
200-byte decimal pair table at 0x7d323d. At 0x44caab7 the last group
branches at 10. At 0x44cab31 it computes the output length from the
remaining index in a ten-byte region. The reserve path calls 0x43bd910
at 0x44cab86 and reloads the vector length. The memcpy call at
0x44cab57 uses GLOB_DAT slot 0x64df508. Subtraction and addition
overflow paths resolve through 0x64df848 and 0x64df520 to 0x1681e40
and 0x1681da0. Both use Location 0x648c650, itoa/src/lib.rs line 215
column 1. census.json retains full raw bodies, differences, decoded
operand destinations, compiler symbols, Location records and paths.

## Implementation and comparison

src/main.rs specializes Serialize for a u32 newtype, with an in-memory
pretty JSON serializer. Route is a two-field probe for the map entry
and shared vector growth. It does not model an entire transfer. The
name Chain and the original Rust declaration are inferences. The
probe uses serde 1.0.229, serde_json 1.0.154 and itoa 1.0.11. Cargo.lock
records the probe dependencies. These are sufficient for this result
and do not establish the original workspace.

| Node FDE | Raw | Outside object fields | Fields | CFI bytes |
|---|---:|---:|---:|---:|
| 0x44caa00..0x44cabab | 391/427 | 391/391 | 9 | 43 |
| 0x466e100..0x466e197, existing control | 128/151 | 127/127 | 6 | 43 |

Only the first row is new. bodies.bin is its untouched post-ThinLTO
STT_FUNC. The only exclusions are the nine four-byte RELA displacements
with addend -4, five PC32, three GOTPCREL and one PLT32. Their
instruction boundaries and effective destinations are checked. The
object decimal table and the two nested path references agree with the
ELF. The map entry calls this same object symbol. Its panic message
and serde_json Location also agree. Both CFI programs agree after the
FDE references and neither has an LSDA. The 142-byte reserve child
matches outside three fields. The key helper in this build is 1046
bytes versus 520 at 0x4713ba0. Its separate registration and the map
entry receive no additional credit. Both CIE links resolve to 0xca6ed8 and the entire 24-byte zR CIE
agrees with both objects. Transitive helpers,
runtime import binding, final placement and the complete caller remain open.

## Reproduce

From the repository root on Linux x86-64, rustc 1.95.0 (59807616e,
LLVM 22.1.2), Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Use cached locked crates. build.sh remaps the two vendor paths and the probe path to stabilize the object string pool. It
records all flags including four codegen units and LLVM inline threshold
225. The only code executed for behavioral checks is the independent
test. No captured program runs.

```sh
p=research/work-items/RE-011-evm-chain-json-44caa00
out=$(mktemp -d work/chain.XXXXXXXX)
for pass in a b; do
    bash "$p/build.sh" "$out/$pass"
    python3 -B "$p/census.py" "$out/$pass" >"$out/$pass.log"
    cmp "$p/offline.log" "$out/$pass.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial comparison used --write. The two clean builds include
55 value and spare-capacity combinations, including 0, 9/10, 99/100,
9999/10000, 99999999/100000000 and u32::MAX. The direct serialize_u32
alternative gives the same length and differs at four unmasked bytes
at offsets 11, 12, 13 and 15. It reverses the load order. Truncation,
a one-byte shift, an opcode flip and omitting each mask are rejected.
The verifier also rejects 35 individual post-authentication changes to
code boundaries, CIEs, FDE lengths, displacements, reserve, literals and paths.
Registration uses python3 -B "$p/register.py" and make catalogue.
No acceptance gate change. Next resolve nonce output and field dispatch
in 0x44daad0..0x44dad77.
