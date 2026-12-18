# RE-011 #3918 | HyperEvm MessagePack field dispatch

Component evm. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e1bf4c8c95. Can the checkpoint writer reproduce both the inline
state traversal and the remaining 14 field dispatches?

## Observations

All addresses are ELF virtual addresses. The ABCI call at 0x3c15054
enters [0x3d33000,0x3d3305c). That wrapper loads hyper_evm from
0x7ba55d in named mode. It exchanges the roles of
the incoming data and writer registers after the moves at 0x3d33031
and 0x3d33034. The E9 at 0x3d3303c targets [0x434af20,0x434b432), an exact FDE.
No direct E8 hit to that FDE. The 53 bytes before the first relocation
occur once in .text. Only the latter FDE is counted here.

Writer +11 selects a 15-entry map or array, then a nested two-entry
map or array. At 0x434b065 the arguments include EvmDbSerde, index 0,
NoEvmDb and length 0. At 0x434b09d the first word at input +0xb38
selects a tree or deque iterator. The latter uses 64-byte strides.
The iterator at rsp+8 goes to 0x412be10 at 0x434b185. The success
word is 0x8000000000000004. The other dispatches follow in this order.

| Named fields | Input offsets | Destination VAs |
|---|---|---|
| latest_block2 | 0 | 0x4212b50 |
| small_block_context, big_block_context | 0x388, 0x738 | 0x43cb920 twice |
| is_initialized | 0xbb0 | 0x4199640 |
| l1_to_evm_native_token_queue, l1_to_evm_erc20_queue | 0xae8, 0xb00 | 0x43cbbf0, 0x43cc390 |
| l1_transfers_enabled | 0xbb1 | 0x43cc4b0 |
| disabled_core_writer_actions, put | 0xb78, 0xb58 | 0x43cc910, 0x43cc010 |
| ul, ub | 0xbb2, 0xb90 | 0x43cc4b0, 0x43cc2d0 |
| ft, mrb | 0xb18, 0x378 and 0x380 | 0x43cc3f0, 0x43cb480 |
| dt | 0xbb3 | 0x43cc4b0 |

census.json records raw caller and target bytes, literal addresses,
all helper FDEs, each call and the six key references in outlined
helpers. The direct body references 13 literals including state2,
evm_db and block_hashes. The other six field names come from LEAs,
lengths and calls to 0x41c6110 inside the field helpers.

## Reconstruction and limits

hyper.rs adapts the MIT writer model from RE-011-i3918-evm-vec-price-2331e60
and the iterator model from RE-004-node115-perp-asset-writers. Field
interpretations follow RE-011-alt-evm-decoders. Word arrays preserve
offsets across opaque payloads. The sink traces dispatch and errors.
Only independent test code runs. It checks named and compact order,
empty deque, singleton tree, both mrb arms and every write failure.
Passing the writer first to latest changed bytes 676 and 679.
Passing the block first matches both registers. The tests do not
establish the internal codecs or complete serialized bytes.

Two clean builds produce the same bodies.bin (unlinked STT_FUNC).
One of one relocation-qualified, zero raw-equal, zero unmatched.
1159/1298 bytes agree raw and 1146/1146 agree outside 25 PLT32 call
operands and 13 PC32 literal displacements. Each has width four and
addend -4. Capstone verifies the field boundaries. Each symbol has
one destination and distinct symbols have distinct destinations.
The 92-byte FDE agrees outside CIE reference and initial PC. No LSDA,
indirect call or vtable operand here. No credit for the wrapper,
callees or data. Original leaf types, link placement, CIE identity,
full component denominator and whole ELF identity remain open.
Next compare the block hash iterator at 0x412be10. No gate change.

## Reproduce

Repository root on Linux x86-64, Python 3.12, Capstone 5.0.7,
pyelftools 0.33. The script copies hyper.rs to tx.rs and runs
rustc +1.95.0 --edition=2021 tx.rs -O -Ccodegen-units=1 --crate-type=bin --emit=obj
and separately --test. offline.log includes the corruption controls.

~~~sh
D=research/work-items/RE-011-evm-hyper-rmp-434af20
python3 -B "$D/census.py" >work/hyper11.log
cmp "$D/offline.log" work/hyper11.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_evm_json_pretty_22eab20_115 tests.test_evm_tx_rmp_structs_115
make verify catalogue-check
~~~

Use --write --register followed by make catalogue to regenerate from base.
