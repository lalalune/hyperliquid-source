# RE-005 #3912 · Pretty JSON ValidatorL1VoteAction at 0x50cee10

Does a tagged Rust serializer recover the complete 5,483-byte writer and
its data references, including the D string and E token call?

This `action-wire` packet uses only Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF virtual addresses. Source base
`7f21f18d2f99514a8d8d5c84635931ecb883bada` supplies the
[earlier vote experiment](../RE-005-vote-cleanup-50cd9b0/). The
[seven-writer check](../RE-005-i3912-validator-vote-writers/) supplies
caller and operand validation. No captured or generated executable runs.

## Observations and inference

The call at `0x4d835ee` in the dispatcher at `0x4d81e00` follows an
eight-byte payload advance and four pointer/length stores identifying
`Action`, `ValidatorL1Vote`, `type` and `validatorL1Vote`. The callee
occupies the complete FDE `[0x50cee10,0x50d037b)`. A relative table selects
D, Q, C, P, G, O and E at writer offsets 73, 1451, 763, 1259, 576, 1639
and 1677. The compiler's seven table relocations and the linked table
both give those offsets, all on instruction boundaries.

The D arm starts a pretty object. It sends the dynamic tag and then the
one-byte D key to `0x510d230`. The two string contents calls go to
`0x50a3510`. At offsets `+0x18d` and `+0x191` it loads the D value pointer
and length from offsets 16 and 24 of the payload. The first version with
`L1VoteText(String)` loaded these before writing the tag and produced
5,467 bytes. A nested `L1VoteText(Text)` gives the observed order. The names
and wrapper depth are model choices. These experiments cannot identify the
original Rust declaration.

The E arm calls `0x50ba9f0` at `+0x714` with the address of the token field.
The previous experimental no-inline wrapper emitted a six-byte indirect
call. This shifted 219 fixed-byte positions before alignment, although the
whole function measured 5,483 bytes. The model moves Token to the types
module and derives serialization of VoteToken with the wire name Unvalidated.
It emits the five-byte direct call. These changes apply in a scratch copy.

## Compiler and data comparison

`bodies.bin` holds the original relocatable function from rustc. The raw
comparison has 4,934 equal bytes. The 151 compiler ELF relocations cover
604 bytes. All 4,879 other bytes agree with both the linked image and #115.
The CIE, CFI, frame extent, resolved personality and complete LSDA agree,
including 68 call sites. `records.json` retains all target addresses, direct
branches, object rows, raw mismatch offsets, linked bytes and helper results.

All 31 PC-relative data operands are checked. They include the table, the
variant and field strings, the unreachable panic literal and the source
locations in `serde_json/src/ser.rs` at line 664 column 42 twice, 2022
column 9 and 2032 column 9. Crate version and build-root path prefixes in
the source paths differ. All 120 calls are followed to their resolved
symbols. Of 24 immediate Rust helpers, 23 agree on fixed bytes and frame
metadata. Duplicate local definitions are resolved against the calling
object and the actual linked code. The linked imports are `memcpy` and
`_Unwind_Resume`.

The derived token helper has 256 bytes versus 253. The build includes
`mov rax, rbx` at helper offset `+0xa5`. The earlier
[independent token result](../RE-005-node115-unvalidated-token-content/)
covers the target form. The current native allocator extents also differ,
178 versus 194 at `0x6355830` and 152 versus 165 at `0x635de30`. No helper
is proposed for additional byte credit. Transitive helper calls and the
whole linked program remain open.

## Reproduction

From the repository root on Linux x86-64 with the hydrated node, Python
3.12.3, capstone 5.0.7, pyelftools 0.32, GNU binutils 2.42 and Rust 1.95.0
(LLVM 22.1.2), use a new output directory per link.

```sh
p=research/work-items/RE-005-i3912-validator-vote-json
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/json_writers.py"
bash "$p/build.sh" work/validator-pretty-a
bash "$p/build.sh" work/validator-pretty-b --candidate work/candidate.json
python3 -B -m unittest discover -s tests -p 'test_action_wire_validator_vote_json_115.py' -v
```

The build uses the existing locked offline dependency graph, the 0.8.14
MessagePack harness and the previous map writer experiment for the same
codegen environment. It builds dependencies and the action library with
six codegen units and the shared harness with four, optimization level 3,
checked overflow and ThinLTO. Saved objects drive the comparison. The
replay independently checks every link before ignoring link addresses,
raw linked bytes and symbol disambiguators across builds.

Controls flip one bit in each fixed byte, retarget each address field and
try truncation, duplicate and missing relocations, swapped D/Q table
entries, a changed D key, a false panic location and an omitted LSDA.
No progress gate is requested. The other two JSON copies require their
own evidence for the compact tag writer and register-passed tuple calls.
