# RE-010 #3912 · Thirty-one action-wire jump tables

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial comparison at 91641e691a5, multisig extension at efe0b05ccf5. No executable was run from the capture.

The [closing table](../RE-010-i3912-action-wire-closing-table/data.tsv) left
these addresses uncovered. Twenty-one arrays have archived compiler block offsets.
Fresh deployment and request builds supply eight and two respectively. [verify.py](verify.py) checks
the archived source hashes, compares each complete user FDE outside its object
relocations, finds the original PC32 operand, and checks the sign-extending
indexed load, addition and indirect jump. Every arm must start an instruction.
For copies it also checks the compiler body against its original FDE.

| Table VAs | Users | Entries per array |
| --- | --- | ---: |
| 0x5dc224, 0x5df3c4, 0x7a527c, 0x7a68ac, 0x92f0d0 | buffered OrderAction readers | 15 |
| 0x5dff48 | MultiSigPayload at 0x20f00b0 | 15 |
| 0x5e26b8, 0x5e26f4, 0x5e2730 | UserGenesis at 0x216e6a0 | 15, 15, 5 |
| 0x5e28f8, 0x5e2934, 0x5e2970 | UserGenesis at 0x2176c40 | 15, 15, 5 |
| 0x5e3824, 0x5e3860 | SetPerpAnnotation at 0x21a3cc0 | 15, 6 |
| 0x5ec7f0, 0x5ec840 | GovPropose and UserSetAbstraction chain selectors | 4 |
| 0x5eca14, 0x7c77bc | Grouping, owned MessagePack | 4 |
| 0x5fc344, 0x5fc354 | Mode writers | 4 |
| 0x5fd3f8, 0x5fd44c, 0x5fd468, 0x5fd4a0 | ValidatorL1VoteAction writers | 7 |
| 0x7a6eb0, 0x7a6eec | SendToEvmWithDataAction | 15, 11 |
| 0x7a7128, 0x7a8654 | NetChildVaultPositionsAction | 15 |
| 0x7a7cb8 | MultiSigPayload at 0x3a1f060 | 15 |
| 0x7bfa28 | DelayedAction | 12 |
| 0x9136b8 | boxed Action | 92 |

[deploy.py](deploy.py) matches three unlinked bodies to the two-unit
[deployment build](../RE-002-node115-deps-wave-deployments/README.md).
Their compiler sections are 140, 140 and 84 bytes. The PC32 operands
have addends −4, 56 and 116 for the three-array sections and −4 and 56
for the two-array section. Each array starts at its own addend plus four.
The compiler's relocation back to the user gives a block offset after
subtracting the word position **within that array**. [deploy.json](deploy.json)
retains the section sizes, bases, body hashes and text addends. A raw
read to the end of the section would incorrectly join distinct tables.

The eight-unit [request build](../RE-002-node115-deps-wave-requests/README.md)
with the shared byte-string feature emits one 104-byte table section at the
12,819-byte user 0x39f0f10. Its PC32 operands at +1131 and +1323 have addends
−4 and 56. [requests.json](requests.json) preserves both bases and all 26
text addends. Two clean builds reproduced the same split and targets.
For the boxed reader, the [archived operands](../RE-005-boxed-action-4d3f940/census.json)
provide all 92 compiler offsets. The first and last destinations are +213
and +457 from the FDE start at 0x4d3f940.

The 408 signed words are computed as user VA plus compiler block offset minus
table VA. Both VAs are observed in #115. [tables.json](tables.json) gives
the source packet and unplaced body hash for each case. The resulting
[tables.bin](tables.bin) equals all 1,632 bytes with no mask. The verifier
rejects reversing the entries, removing the final entry, a destination just
past the function, and a changed user instruction for each array.

This comparison adds no code window, owner
change or gate. It uses target layout and does not establish a link, a
unique serializer type or the equivalence of callees. In particular, the
copies may call different serializers.

The [rebuilt multisig reader](../RE-010-node115-multisig-payload-20f00b0/README.md)
now matches all 4,166 fixed bytes. Its PC32 field at +423 selects 0x5dff48.
The object supplies fifteen offsets including nine references to the same
block at +1601. All 60 placed bytes match. This table follows the original
thirty in the binary to preserve their source offsets. At efe0b05ccf5 with
this addition, 60 of the original 176 uncovered addresses in the closing
table still fall outside registered data windows. Coverage here only tests
the address, not the full extent of the referenced object.

```sh
bash research/work-items/RE-010-i3912-action-wire-jump-tables/build.sh work/aw-jumps
python3 -B research/work-items/RE-010-i3912-action-wire-jump-tables/verify.py
python3 -B -m unittest tests.test_i3912_action_wire_jump_tables_115
```
