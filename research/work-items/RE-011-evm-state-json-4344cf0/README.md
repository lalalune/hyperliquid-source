# RE-011 #3918 | Pretty JSON EvmState in HyperEvm

Component evm. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base e1bf4c8c95. Does the writer under state2 use the input
pointer directly for block_hashes, and what does it pass for evm_db?

## Observations

ELF virtual addresses. One E8 scan hit at 0x434b4e7 in the registered
parent [0x434b440,0x434b8c4), between the state2 and latest_block2
key references. The callee covers [0x4344cf0,0x4344f8d) by .eh_frame.
The writer increments indent depth at +24, clears +32, appends 0x7b,
then passes the six bytes evm_db from 0x7caadd to 0x4713ba0. The
compound tag 1 leads to an unreachable-code panic. Otherwise it reserves
space if fewer than two bytes are free and writes 3a 20.

At 0x4344d94 a LEA passes rsp+7 to 0x38c3aa0 with the serializer.
A nonzero return skips the next field. Success sets byte +32 and passes
block_hashes (12 bytes from 0x7caae3) with the original input pointer
in rcx to 0x4659060 at 0x4344dc3. The end path tests the compound
state, decrements depth, optionally emits a newline and repeats the
indent with memcpy before appending 0x7d. All five reserve calls land
at 0x43bd910. census.json contains the caller context, full target
bytes, source operands, destination map, helper FDEs and dynamic slots.

## Interpretation and comparison

state.rs models a local empty enum marker following the reader model
in RE-011-alt-evm-decoders. The zero-sized marker explains a stack
address without preceding payload stores. Keeping the marker reference
opaque preserves the out-of-line call ABI. Serializing a promoted
constant instead gave a 669-byte candidate with mov edi,1 and five
unmasked differences at 164 through 168. The block hash vector models
the entry call boundary only. Neither the actual collection type nor
the algorithms at 0x38c3aa0 and 0x4659060 are established by this match.

Two fresh locked builds give the same unlinked STT_FUNC in bodies.bin.
One relocation-qualified instance, zero raw-equal, zero unmatched.
604/669 raw, 597/597 outside eight PLT32 calls, six PC32 data fields
and four GOTPCREL fields (width four, addend -4). Distinct symbols have
distinct destinations. All six literals match, resolving definitions
across codegen units. The three Location pointers resolve via RELATIVE
to 0x449ad3 and match the 59-byte vendored serde_json ser.rs path at
664:42, 2022:9 and 2032:9. The comparator includes the source symbol
value within its section before applying each relocation addend.
The first replay from a different checkout varied only in three
ThinLTO symbol suffixes from one module. census.json retains the raw
names. The two local builds must agree exactly. Cross-checkout replay
allows only a one-to-one renaming of numeric .llvm. module suffixes
and compares all other JSON bytes and the object body exactly.
GOT bindings are memcpy via GLOB_DAT and three RELATIVE panic targets.
The 76-byte FDE agrees outside the initial PC and CIE reference. No
LSDA or vtable operand. Complete CIE, helper bodies, dependency graph,
link placement, component denominator and whole ELF identity remain
open. No gate change. Next compare the marker helper at 0x38c3aa0.

## Reproduce

From repository root, Linux x86-64, Python 3.12, pyelftools 0.33,
cargo and rustc 1.95.0. census.py copies the MIT
RE-011-node115-evm-json-pretty-22eab20/harness including Cargo.lock,
adds the state fixture and retains the field specializations. It uses
src/node-runtime/vendor offline, remaps serde_json-1.0.154 to
/home/ubuntu/hl/code_Mainnet/z_vendor/serde_json, and runs cargo rustc
--release --locked --offline -j5 with -Csave-temps -Ccodegen-units=16,
ThinLTO, opt-level 3 and overflow checks. Only the independent tests
execute. offline.log records empty and nested indentation, short writer,
wrong helper and Location, extent, opcode and mask controls.

~~~sh
D=research/work-items/RE-011-evm-state-json-4344cf0
python3 -B "$D/census.py" >work/state-json11.log
cmp "$D/offline.log" work/state-json11.log
(cd "$D" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest tests.test_evm_json_pretty_22eab20_115 tests.test_evm_tx_rmp_structs_115
make verify catalogue-check
~~~

To regenerate from base use --write --register and make catalogue.
