# RE-011 #3918 | Block context defaults, block and transfer readers

Component evm. Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source reference 44136e308d with the comparison routines of
RE-011-evm-json-tx-1eddfc0. Can the same build reproduce the two
BuildBlockContext defaults and the cleanup in the EvmBlock reader at
0x22eb590? Static analysis only. No gate request.

## Observations

All coordinates are ELF VAs with exclusive ends. census.json records each
unique FDE and CIE, source STT_FUNC and offset into bodies.bin, target
bytes, operands, descriptors, caller records and helper destinations.
Direct xrefs use the .text E8/E9 scan with instruction decoding from
enclosing function starts. The four calls to each default are indirect.
The scan for those is limited to the two HyperEvm caller FDEs.

| Inferred specialization | Target range | Raw equal | Object fields |
|---|---|---:|---:|
| EvmBlock | 0x22eb590..0x22eb998 | 913/1032 | 31 |
| L1ToEvmNativeTokenTransfer | 0x1f64de0..0x1f65756 | 2221/2422 | 53 |
| Big context | 0x434b950..0x434b99c | 76/76 | 0 |
| Small context | 0x434b9a0..0x434b9ec | 76/76 | 0 |
| Optional block A | 0x22ace50..0x22acfb9 | 342/361 | 5 |
| Optional block B | 0x4519ed0..0x451a039 | 341/361 | 5 |
| ERC20 vector | 0x1e2a290..0x1e2a57d | 655/749 | 24 |
| ERC20 deque | 0x1e2e3f0..0x1e2e851 | 997/1121 | 32 |
| ERC20 vector visitor A | 0x26786e0..0x2678986 | 623/678 | 14 |
| ERC20 vector visitor B | 0x38af760..0x38afa06 | 625/678 | 14 |
| Vector result drop | 0x1d9f8b0..0x1d9f9db | 281/299 | 5 |
| Deque result drop | 0x1da33b0..0x1da343b | 122/139 | 5 |
| TxEip1559Wire result drop | 0x1db8d20..0x1db8e0a | 210/234 | 6 |
| TxEip2930Wire result drop | 0x1db8e10..0x1db8eea | 194/218 | 6 |
| SealedBlockWire result drop | 0x1d92c50..0x1d92ce6 | 121/150 | 8 |
| EvmState result drop | 0x1d9dae0..0x1d9dbc6 | 212/230 | 5 |

At 0x1e97333 and 0x1e97c93, FF 15 calls use slot 0x64e2988.
At 0x1e97885 and 0x1e97d59 the slot is 0x64e2990. The other reader
uses the first slot at 0x404653a and 0x4046e50, the second at 0x4046a3a
and 0x4046efa. Both slots have RELATIVE records. The first points to
0x434b9a0, which writes 2000 at +0x3a0 and 15768000 at +0x3a8.
The second points to 0x434b950, which writes 60000 and 525600 at
the same offsets. Both store 2 at offset zero. These are the defaults
described in RE-011-alt-evm-decoders. In the model each bucket count
multiplied by its width gives 31536000000 milliseconds. Both complete
functions now compare raw equal, excluding the intervening CC padding.

At 0x1ee41f1 and 0x1ee4769, BuildBlockContext calls 0x22ace50.
Its call at 0x22acf3f reaches the same 0x22eb590 as 0x1e967a2
and 0x1e96c3d. The block decoder uses two enum access paths at
0x1e21d60 and 0x1decb60. It references SealedBlockWire at 0x5eb312,
header and body via 0x642e220 and the reader at 0x1e8b2f0. The
conversion uses slot 0x64e25a8 pointing at 0x41d5d90. On cleanup,
0x22eb96e loads the address of the slot at rsp+0x3a8 and 0x22eb976
calls 0x23095a0. The latter begins 41565350488b1f and dereferences
rdi. The other arm passes rsp+0x3a0 to 0x2309250 at 0x22eb985.

The native transfer reader at 0x1f64de0 has caller 0x26887dd,
a two-element diagnostic, wei and user keys, and an Expected method
at 0x22f5740. The two ERC20 visitors reference the same six field
names ending in send_to_evm_data, via 0x642d270 and 0x646e780.
They call distinct readers at 0x1e6cb10 and 0x40cd750. The vector
sequence reader calls the first visitor at 0x1e2a352. The vector and
deque readers enter their corresponding result drops from two sites
each. The four other result drops each have four direct sites in one
parent, respectively 0x1e475f0, 0x1edb120, 0x1e8b2f0 and 0x1f8aeb0.
Names on drop specializations are model assignments. Equal layouts can
produce identical code for unrelated types.

## Implementation and comparison

The independent Rust implementation comes from
RE-011-node115-evm-json-readers/harness, especially l/src/node.rs and
l/src/state.rs. As in RE-011-evm-json-tx-1eddfc0, the replay substitutes
vendored serde_json 1.0.152 in the temporary manifests and lock, and
remaps its path to /home/ubuntu/hl/code_Mainnet/z_vendor/serde_json.
The baseline release build produced 488bbc24a8030000 at +990 in the
block reader. The object had the correct length but differed at +991.
Retaining the serde_json error drop pointer in the crate root still
produced mov. Adding retain.rs to the node module and calling its generic
function from exercise_all keeps both error drop addresses available in
the reader compilation unit. This produces 488dbc24a8030000, the target
lea. This is a compiler experiment. It makes no claim about the original
source containing such a function. No object or target bytes are patched.

The first four rows are EVM code (3286/3606 raw). The next six belong to
serde or serde_json (3583/3948), the last six to rust-core (1140/1270).
Two raw-identical and fourteen relocation-qualified functions, zero
unmatched within the selection. Of 8824 bytes, 8009 match raw and all
7972 outside 213 disjoint four-byte object fields match. The fields are
95 PLT32, 78 GOTPCREL and 40 PC32, all addend -4. No other text masks.
The option and vector visitor objects each explain two disjoint target
copies. Each target byte counts once. The optional reader at 0x4519ed0
calls 0x4212d60, whose 1020-byte body remains outside this comparison.

census.py checks one-to-one symbol destinations per window, 38 direct
data comparisons, descriptor ABS64 links against target RELATIVE slots,
helper FDE starts, memcpy and _Unwind_Resume dynamic symbols, CIEs,
CFI programs and LSDA bytes where present. The personality field resolves
via 0x64efa28 to 0x5cad7b0. The four non-LSDA functions have equal zR CIEs.
The exact object symbols connect optional A to EvmBlock, the vector
reader to visitor A and both container readers to their own drops.
operands.py decodes every instruction and checks signed effective addresses
and nonoverlap. Replays use the preceding packet's bijective symbol and
demangled-path checks for compiler name drift across checkout paths.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, binutils
2.42, rustc 1.95.0. From the repository root with work/ available run

```sh
D=research/work-items/RE-011-evm-block-json-22eb590
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B "$D/census.py" >work/block-json.log
cmp "$D/offline.log" work/block-json.log
python3 -B "$D/operands.py"
objdump -d --start-address=0x434b950 --stop-address=0x434b9ec artifacts/node/115/hl-node
objdump -d --start-address=0x22eb590 --stop-address=0x22eb998 artifacts/node/115/hl-node
```

Two clean cargo +1.95.0 build --offline --release --locked -j5 runs,
opt-level 3, ThinLTO, overflow checks, save-temps and v0 symbols.
Only the independent checks.rs tests run. These exercise null, missing
header, invalid variant, native width and partial, empty and nonempty
queues. offline.log includes swapped slot, mov/lea, short and long body,
changed opcode, missing and duplicated relocation and changed literal
controls. Use --write to regenerate local evidence and --register on
a tree without these entries before make catalogue.

## Limits

The conversion and error model in node.rs uses stand-ins. The original
type graph, full HyperEvm layout, external calls, remaining vtables,
transitive helpers and final link remain unresolved. No captured execution
or whole-component denominator. Next compare the 0x4212d60 cleanup
and conversion path to the 0x22eb590 build. Neither full HyperEvm parent
is credited. Identity stays open.
