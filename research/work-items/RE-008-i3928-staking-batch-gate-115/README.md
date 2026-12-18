# RE-008 / #3928 — When does the staking batch gate return true?

Staking Slice B, bx_wcpz3wf6_agent-3. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `1d17de62a88ff47b973989961ffa774445966166`. Scope is the
previously unregistered helper, this packet and its fp-staking entry.
No gate changes.

## Observations

The [staking inventory](../RE-008-node115-staking-mapped-inventory/inventory.tsv)
and [batch callers](../RE-009-node115-abci-batch-runner/README.md) identify
the helper. GOT 0x64e6430 resolves to 0x3c3cfc0. The .eh_frame record at
section offset 0x1ac70c covers 0x3c3cfc0..0x3c3d235.

| In order | Static observation | Result |
| --- | --- | --- |
| 0x3c3cfe1 | Address at batch +32 is in the tree at state +0x2f0 | true, including empty batches |
| 0x3c3d0bf | Membership query on state, chain byte and that address returns zero | false |
| 0x3c3d0cd | Mode byte is zero, count is nonzero and every 360-byte row has dword 0xdc at +16 and the fourth argument at +56 | true |
| 0x3c3d125 | Copied address is in the tree at state +0x180 | false |
| 0x3c3d1c9 | Remaining batches | true only for nonempty batches where every row passes the test below |

The last loop subtracts 134 from the qword at +16, selecting 20 on
borrow. It accepts low dword 86 or 87, or full index 60 with byte 2
at +24. The early hash-only path therefore precedes the second set
check. An ordinary mixed-vote batch cannot take that early path.

## Interpretation and limits

The [digest tags](../RE-005-node115-digest-vote-action-tags/README.md)
identify VoteL1Hash and VoteAbciDigest. The [signer handler](../RE-010-node115-signer-handler/README.md)
identifies CSigner at index 60. The fourth argument is interpreted as
height. Mode, bypass and restricted name the observed roles here. No
claim about how the two sets are populated or final batch acceptance.
The external Rust signature models [signer membership](../RE-008-node115-staking-crate-map/history-signer-admission/README.md).
Its implementation is outside this comparison.

The Rust enum models only the accessed fields. The nested tag extremes
and placeholder variants recover the observed discriminant arithmetic
and stride. They do not model general action construction or encoding.
Keeping the copied signer alive through the final loop produced a 632-byte
candidate. Scoping it to the membership checks and using opt-level 2
reproduces the full 629-byte window. The compiler settings are experimental.

Of one selected FDE, zero are raw equal, one is relocation-qualified, zero
unmatched. The unlinked symbol is unchanged. The only raw differences are
three four-byte GOTPCREL fields, each with addend -4. Both memcmp loads
(+0x49, +0x184) select GLOB_DAT 0x64dfb50. The is_signer call (+0x101)
selects 0x64e7738, RELATIVE to 0x3c3b2b0. No literal, jump table or other
data references. No helper, unwind, component or ELF identity claim.

## Evidence

Change types: non-ui

Test results: On Linux x86-64 with rustc 1.95.0 and Python 3.12, both
builds agreed. The control suite rejected one mutation at each byte,
each symbol swap and four same-size Rust variants. Three Rust tests cover
the layout, both sets, mode, empty input, height, mixed tags, nested tag
boundaries and the signer subtag. Run from repository root.

```sh
p=research/work-items/RE-008-i3928-staking-batch-gate-115
python3 "$p/verify.py" --rebuild
python3 -m pytest -p no:cacheprovider -q -s "$p/test_gate.py"
objdump -d -Mintel --start-address=0x3c3cfc0 --stop-address=0x3c3d235 artifacts/node/115/hl-node
```

Proof of change: [records.json](records.json) records 617/617 equal
non-relocation bytes, raw differences and symbol bindings for the
[compiled Rust symbol](body.bin). The verifier adapts the signer lookup
packet and uses the batch-1 ELF parser.

Runtime logs: [offline.log](offline.log) retains the double build and
negative results. Only the Rust test fixture ran. Node checks were static.
