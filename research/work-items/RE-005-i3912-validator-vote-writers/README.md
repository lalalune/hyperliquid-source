# RE-005 #3912 · ValidatorL1VoteAction writers

Which tagged serializers receive the `validatorL1Vote` arm, and does the remaining owned MessagePack copy agree with a linked Rust build?

The component is `action-wire`. This packet targets only Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Analysis used base `7f21f18d2f99514a8d8d5c84635931ecb883bada` and the
[previous Rust packet](../RE-005-node115-vote-msgpack-serializers/) from
`4ee5fb0e460f1b49ddf71de817192f49a1ba31c0`. Its tenth comparison already
matched the unlinked object at `0x50d0cc0` and explicitly left that address
out of its nine registered windows. This packet checks that result using
a real link, follows each call to its actual symbol, and compares the
immediate Rust helper bodies. The only proposed new window is `0x50d0cc0`.

## Static observations

All coordinates are ELF virtual addresses. The seven complete target FDEs have
distinct call sites. Each caller advances the payload by eight bytes, stores
four string pointer and length pairs for `Action`, `ValidatorL1Vote`, `type`,
`validatorL1Vote` and passes the tagged serializer to the call. Those stores
are checked directly in caller code. Each writer uses a seven-entry relative
jump table. The Rust variant order inferred from the model is D, Q, C, P, G,
O, E. In the owned copy the table resolves to instruction offsets 76, 921,
505, 709, 293, 1,133 and 1,164. All seven entries also agree with the object's
table relocations and the linked table.

| Writer | FDE bytes | Dispatcher | Call | Inferred format | Data operands | Calls |
|---|---:|---|---|---|---:|---:|
| 0x50cd9b0 | 5,208 | 0x4d84400 | 0x4d85e1a | MessagePack borrowed | 26 | 92 |
| 0x50d0cc0 | 5,085 | 0x4d86d80 | 0x4d8879a | MessagePack owned | 26 | 91 |
| 0x46d0470 | 5,078 | 0x36b1600 | 0x36b301a | MessagePack borrowed | 26 | 91 |
| 0x46cde00 | 5,088 | 0x36b3f80 | 0x36b599a | MessagePack owned | 26 | 91 |
| 0x50cee10 | 5,483 | 0x4d81e00 | 0x4d835ee | JSON pretty | 31 | 120 |
| 0x50d20a0 | 5,115 | 0x4d89700 | 0x4d8aeee | JSON compact | 27 | 113 |
| 0x46d1dd0 | 5,480 | 0x36aef70 | 0x36b075e | JSON pretty | 31 | 120 |

`records.json` includes the dispatch bytes, FDE bounds, internal direct
branches, literal strings, tables, panic locations, direct and indirect call
operands and resolved target body hashes. Every jump table points to seven
distinct instruction boundaries. The four tuple calls and the O helper have
separate addresses in each writer. The E arm carries `token`, `technicalStaker`,
`treasuryStaker`, `treasuryEvmAddress` and `evmRebalanceContract`. Format names
and wrapper types are inferred. JSON-specific evidence includes the line
and column pairs in `serde_json/src/ser.rs`, 641/42 in the compact copy and
664/42 twice plus 2022/9 and 2032/9 in each pretty copy.

## Compiler comparison

The previous packet's `third/Cargo.lock`, `actions/src/vg.rs` and `src/main.rs`
supply the unchanged independent Rust model and build roots. The build
validates that packet's manifest, uses the in-tree dependency paths and
retains the compiler objects. It omits the earlier dummy linker flag.
The probe uses four codegen units, ThinLTO, optimization level 3, overflow
checks, v0 symbol names and the earlier model's module weights. The weights
and crate boundaries are compiler search choices. They have no independent
source-level claim. Neither executable is run.

At `0x50d0cc0`, `bodies.bin` is exactly the compiler's relocatable function.
4,651 of 5,085 bytes match before normalization. The 117 four-byte relocations
come from that object's ELF relocation section. There are 26 data operands
and 91 calls. All 4,617 fixed bytes agree. Raw difference offsets are retained.
The complete frame range, CIE, CFI, personality, LSDA including all 59 call
sites and resolved type entries agree using `tools/unwind_compare_115.py`.
The 25 literal references and the full table are checked in the linked
image. The build verifies that the short role at every call from the earlier
packet agrees with the actual demangled symbol. Generic aliases may share code.

Of 24 distinct direct destinations, 17 Rust helper objects agree in all
fixed bytes and frame metadata. These include tuple and struct start/end,
the O variant, Content conversion, drop glue and growth paths. Each comparison
retains compiler bytes, relocation rows, raw differences and frame data.
The four other Rust objects have unequal extents. Their direct call symbols
guide identification but cannot prove their implementations. The two native
allocator functions also differ. Both PLT entries resolve to `_Unwind_Resume`.

| Target | Role | Compiler bytes | #115 bytes |
|---|---|---:|---:|
| 0x530dca0 | entry of tag and text | 219 | 222 |
| 0x5308f90 | entry of D and L1VoteText | 221 | 224 |
| 0x5305840 | map end | 284 | 291 |
| 0x5963a10 | vector reserve | 127 | 142 |
| 0x6355830 | jemalloc allocation | 178 | 194 |
| 0x635de30 | jemalloc deallocation | 152 | 165 |

## Reproduction

Run from the repository root on Linux x86-64 with the hydrated #115 artifact,
Rust 1.95.0 (LLVM 22.1.2), GNU binutils 2.42, Python 3.12.3, capstone 5.0.7
and pyelftools 0.32. Cargo is locked, offline and single-job. The script accepts
a fresh directory under `work/`. On an older base, the reference commit must
exist in the local Git object store for the static archive fallback.

```sh
p=research/work-items/RE-005-i3912-validator-vote-writers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/validator.py"
bash "$p/build.sh" work/validator-owned-a
bash "$p/build.sh" work/validator-owned-b --candidate work/candidate.json
python3 -B -m unittest discover -s tests -p 'test_action_wire_validator_vote_writers_115.py' -v
```

Rebuilds compare the exact relocatable writer, decoded data, call bindings,
all helper inputs and comparison results. Rust disambiguators, link addresses
and the raw linked bytes are build-specific. Each link is independently
checked before those fields are omitted from the cross-build comparison.
`offline.log` records the two builds and the standalone tests.
Corruption controls flip one bit in turn at every fixed byte and each
relocation operand. They also exchange table entries, change the D key,
drop the LSDA, truncate the body, and duplicate or omit a relocation.

No gate is requested. The three JSON writers have static referent checks
only in this packet. The three registered MessagePack copies and every
callee are excluded from the proposed window. Transitive helper bindings,
the six size gaps, exact nominal types, runtime behavior and whole-ELF
equivalence remain open. The next question is which generic string and
map specializations produce the JSON D arm at all three call sites.
