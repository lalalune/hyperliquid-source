# RE-009 #3923 ABCI checkpoint context

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference c2c8a2aa60. Can the checkpoint writer for ctx be
reconstructed with the nested hardfork inline?

## Evidence

ELF virtual addresses throughout. 0x422ed40 calls 0x3c13960 at
0x422ee82. The latter tests the named flag at 0x3c13abe, addresses
ctx at 0x7b9f2a and calls 0x41c6110 to write the three-byte key.
At 0x3c13ae8 it passes r15 as the record and r14 as the serializer.
The direct call at 0x3c13aee selects **[0x421d2c0, 0x421d729)**.
The target chooses map or array framing for thirteen fields,
including a nested two-field hardfork. Errors short-circuit.

| Fields in emission order | Record byte offsets | Target observations |
| --- | --- | --- |
| hardfork_height | 16 | 0x421d36d calls 0x3d517e0 |
| hardfork | 24, 32 | version loaded before its key, round after its key. Both use 0x3d517e0 |
| height | 40 | Word via 0x421d4b1 |
| tx_index | 0, 8 | Present word to 0x3d517e0 or absent via 0x4199820 |
| round | 48 | Word via 0x421d590 |
| time, prev_time | 96, 108 | References to 0x4309920 with nested Time at 0x459f78 |
| next_oid, next_lid, next_twap_id | 56, 64, 72 | Dynamic keys through 0x4308ab0 |
| system_nonce | 80 | Key 0x7c81a6 inside 0x4309650 |
| use_system_nonce | 120 | 0x43096f0 calls marker conversion 0x3d52310 |
| mac | 88 | Separate field helper 0x4308dc0 |

The [reader model](../RE-001-node115-fam-a-type-drop-glue/harness/l/src/agents.rs)
suggests Option<usize>, Round and Time. These are layout hypotheses.
A u64 option has the same width here. Mac models a distinct helper
instantiation. Neither its type name nor its domain semantics is proven.

## Reproduce

From the repository root, Linux x86-64, Python 3.12, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0. [rebuild.py](rebuild.py) adapts
the MIT [901-byte context probe](../RE-008-node115-abci-context-rmp/)
in two fresh directories, retaining its Cargo.lock, serde 1.0.228,
rmp 0.8.14, rmp-serde 1.3.0, chrono 0.4.46 and tikv-jemallocator 0.6.0.
Release opt-level 3, ThinLTO, overflow checks, 16 CGUs, -Csave-temps,
four jobs. No linked driver or captured program is executed. Omit
the fetch command with a warm cache.

```sh
p=research/work-items/RE-009-i3923-abci-checkpoint-context
python3 -B "$p/rebuild.py" work/ctx-a --fetch
python3 -B "$p/rebuild.py" work/ctx-a
python3 -B "$p/rebuild.py" work/ctx-b
python3 -B "$p/verify_ctx.py" work/ctx-a work/ctx-b >work/ctx.log
cmp "$p/offline.log" work/ctx.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --save to verify_ctx.py. On the unregistered base
run `bash "$p/register.sh"` then `make catalogue`.

## Comparison and limits

The extra holder in the previous harness shares the hardfork field,
which outlines it. Here the holder instead varies the boolean and
Mac field keys. The 1,129-byte compiler symbol in bodies.bin has 977
equal raw bytes and 969/969 equal outside fourteen PC32 and twenty-six
PLT32 fields of four bytes, addend -4. Both builds agree. census.json
records the target bytes, slots, destinations, data and helper results.
The 24-byte CIE and placed 68-byte FDE match. No LSDA or vtable operand.
The only other fixed match, 0x276a2d0, calls 0x25e7670 for the first
length instead of 0x3d4f6d0. No twin credit.

The next_dil control preserves the entire symbol but changes a literal.
Moving the Round wrapper from the nested round to version preserves
the extent and keys but breaks the fixed comparison. One bit per
fixed byte, all 40 destinations and both off-by-one extents are checked.

Four direct helper bodies qualify independently of their relocations.
The two framing writers, string, unsigned integer, time and boolean
writers differ in size. See offline.log for all lengths. In particular
the chrono dependency is a probe version and the checked Time dispatch
does not prove matching time formatting. No helper credit. Recovering
these six boundaries, their transitive dependencies and final placement
remains open. No gate change.
