# RE-005 #3912 · Register arguments in the tagged pretty JSON vote writer

Which Rust model reproduces the `ValidatorL1VoteAction` writer at `0x46d1dd0`,
including its immediate Rust calls and the E arm's token serializer?

This `action-wire` packet concerns only Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are ELF virtual addresses. The reference sources are
`7f21f18d2f99514a8d8d5c84635931ecb883bada`, the
[seven-writer verifier](../RE-005-i3912-validator-vote-writers/) from
`161f46fdd3f5d9c587a51b5fb76da658eb9876e6` and the
[other pretty JSON profile](../RE-005-i3912-validator-vote-json/) from
`1cdfc07b34554c1299e5c1f3c6e16c8a49f546ff`. Only static analysis and
offline builds were performed. Neither executable was run.

## Observations

The dispatcher at `0x36aef70` advances its payload by eight bytes and
stores pointer and length pairs for `Action`, `ValidatorL1Vote`, `type` and
`validatorL1Vote` before its call at `0x36b075e`. The callee fills the
entire FDE `[0x46d1dd0,0x46d3338)`. Its signed relative table at
`0x7d7b58` selects D, Q, C, P, G, O and E at offsets 73, 1067, 747, 893,
576, 1239 and 1282. All seven point to instruction boundaries.

Four tuple calls to `0x471cb10` pass the variant name in rdx and the
one-byte length in ecx. The O arm restores the stack and tail jumps to
`0x47206e0`. The E arm calls the struct variant helper at `0x471d200`
and the token serializer at `0x469a670`. Its five fields use the keys
`token`, `technicalStaker`, `treasuryStaker`, `treasuryEvmAddress` and
`evmRebalanceContract`.

## Rust model and comparison

The common profile uses `L1VoteText(Text)` for D. In the scratch model,
`register.patch` places `Unvalidated` in the vote module, preserves its
old import path by re-export, and keeps the struct method pointer in the
additional generic harness. Removing the tuple and newtype method pointers
lets LLVM pass the reduced argument lists. With `Unvalidated` outside
the vote module the register experiment measured 5,451 bytes with a
0xc8-byte stack allocation. The matching profile uses 0x108 bytes.
These module choices and inferred names do not identify the original
source layout.

The intermediate model called `VoteToken<Token>` in E. It matched the
writer itself but produced a 256-byte helper. Using `Unvalidated<Token>`
in E and keeping the separate harness type for its other caller reproduced
the 253-byte helper in the same link. The earlier result is retained in
`offline.log`. The final object also equals the archived object in the
[independent token packet](../RE-005-node115-unvalidated-token-content/).
The check follows the E call, compares all 209 fixed helper bytes, and
verifies all 11 helper referents including both wrapper names, allocation,
drop, cleanup and unwind paths in both images.

| Measured scope | Result |
|---|---|
| Complete compiler writer and target FDE | 5,480 bytes, 4,905 raw equal |
| Actual four-byte ELF relocations | 31 PC32, 67 PLT32, 53 GOTPCREL |
| Outside those 151 fields | 4,876 of 4,876 equal |
| Unwind metadata | CIE, CFI, personality and LSDA including 67 sites agree |
| Direct Rust helpers | 24 of 24 agree on fixed bytes and unwind metadata, 105 call operands |
| Compiler bodies of those helpers | 8,495 bytes total, 7,547 fixed bytes equal |
| Native calls | Six allocations and four deallocations |
| Imports | One memcpy and four _Unwind_Resume sites |

`bodies.bin` is the complete unlinked compiler writer. `records.json`
retains raw mismatch offsets, ELF relocation rows, linked bytes, helper
comparisons and resolved referents. The 31 data operands cover the table,
literal strings and serde_json source locations at line 664 column 42
twice, 2022 column 9 and 2032 column 9. Source path comparison permits
the vendor prefix and crate version in the compiled path. The verifier
compares each link independently before dropping build-specific addresses
and symbol disambiguators for comparison between builds.

## Reproducing the result

From the repository root, use Linux x86-64, Rust 1.95.0 with LLVM 22.1.2,
GNU binutils 2.42, Python 3.12.3, capstone 5.0.7, pyelftools 0.32 and the
hydrated node. Cargo is offline and locked. The build uses checked overflow,
optimization level 3, ThinLTO, six action library codegen units and four
harness units. Both builds must use fresh directories.

```sh
p=research/work-items/RE-005-i3912-validator-vote-json-siblings
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py"
bash "$p/build.sh" work/vote-register-a
bash "$p/build.sh" work/vote-register-b --candidate work/candidate-helper.json
python3 -B -m unittest discover -s tests -p 'test_action_wire_validator_vote_json_register_115.py' -v
```

Controls change every fixed byte and each address operand individually,
exchange D/Q table entries, alter a key and a panic line, remove the LSDA,
truncate the writer and duplicate or remove a relocation. A redirected E
call passes the fixed-byte comparison and fails the token binding check.

Only the complete writer is proposed for registration. No gate change or
additional helper credit is requested. The allocator extents remain different
in this build, 178 versus 194 bytes at `0x6355830` and 152 versus 165 at
`0x635de30`. Transitive bindings beyond the immediate helpers and token
path, runtime semantics and whole-ELF identity remain open. The next
question is whether the same link can reproduce the allocator call targets.
