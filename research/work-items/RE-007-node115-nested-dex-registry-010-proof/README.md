# RE-007 #3920 · Two name lookups on the quote migration path

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base for static replay is `9f641c3d1595b6eea2d0a3686ae5d7fc7c47c512`.
Non-UI evidence only. All changes are in this packet.

## Question and prior work

Which lookup supplies the index to the two migration helpers?
[Quote migration state](../RE-007-node115-quote-migration-state/README.md)
records the parent at 0x2c47660 and the helper writes in both copies.
[Annotation projection](../RE-010-i3920-dex-registry-ownership-annotation-state-projection/README.md)
follows a separate symbol lookup. This replay connects action byte 16 through
both name calls to the indexed helper in each of those dispatcher copies.

The child at `src/dex-registry/identity/clearinghouses_names/l1/Cargo.toml`
provides the reconstructed get_by_name in src/clearinghouses.rs. Its dexreg_ext
dependency supplies layout carriers and the sibling app keeps functions linked.
Neither the black_box calls nor the validate_name caller shape establish production
callers. The existing [name scan](../RE-007-node115-dex-registry-logic-byte-matches/README.md)
supplies the source identification. The seed catalogue has no inferred seeds.
No new implementation window or gate is requested.

## Observations

All coordinates are ELF VAs. The verifier reads five actual .eh_frame records
and their CIE encoding, decodes each range completely and checks the selected
instructions and branch destinations. The three signed relative switch entries
per dispatcher are read from .rodata. All four RIP-relative calls use slot
0x64e6a68 with sole R_X86_64_RELATIVE addend 0x446af70. On the checked nonempty
first-candidate match path that FDE reads the schema through row+0x4a0 and
returns the row pointer at result+8 with word 0x1a2 at result+0.

| Dispatcher | Registry from RSI | First lookup | Second lookup | Call to indexed helper |
| --- | --- | --- | --- | --- |
| 0x55aca20 | +0x1330 | 0x55ad075 | 0x55aef6b | 0x55b018b → 0x55a8820 |
| 0x55b2720 | +0x7c0 | 0x55b2d75 | 0x55b4c6b | 0x55b5e8b → 0x55a72e0 |

1. Tag 16 loads action+0x18 as length (unsigned ≤100) and +0x10 as pointer.
   First success selects the row at stack+0x78. Its +0x378 must differ from
   INT64_MIN on this path. Byte +0x468 selects arm 1. The SIMD mask must be
   0xffff after comparing schema+0x70..+0x83 with the 20 bytes from entry RDX.
   MOVD zeroes the upper lanes, so the second comparison constrains four extra
   bytes. Both intervening count tests see zero. The row niche is tested again.
2. The second tag-16 switch reloads the name via a 16-byte copy from action+8
   to stack+0x250 and a separate length reload. The second call writes at
   stack+0xf0. Its non-success edge copies 112 bytes to output+0x10 and
   writes outer byte 15. This edge precedes the unsigned action+0x30 <101
   test. Failure of that length test stores word 0x158 and the length at
   output+0x28, with outer byte 15.
3. On success with length ≤100 the dispatcher loads stack+0xf8, then **the
   second row's +0x50** into RDX. The earlier +0x50 load into R12 has been
   overwritten by action+0x28. RCX points to the copied action+0x20 triple,
   R8 to the copied +0x38 block. RSI is the original owner. The direct helper
   compares RDX to registry+0x10 and uses registry+8 plus RDX times 0x510
   on the in-bounds edge. No pointer equality between the two rows is required
   to derive the argument source.

## Interpretation and limits

Action name migrateDexQuoteToken, deployer, and PDI are inferred from the prior
packets and field uses. The +0x50 field acts as an index even if the lookup
found a row at a different position. The selected path assumes stable inputs,
ordinary ABI returns and matching address bytes. Alternate error blocks are
static edges only. In particular a second miss may be infeasible with unchanged
data. The comparison and cleanup callees, other arms, unwinding and subsequent
migration effects remain outside this proof. No captured execution, Rust
equivalence, byte masking, or new compared bytes.

## Offline replay

Run at repository root on Linux AMD64. Python and decoder versions are in
[offline.log](offline.log). Different decoder formatting can change the replay.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-nested-dex-registry-010-proof
python3 "$p/verify.py" >work/n010-replay.log
diff -u "$p/offline.log" work/n010-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The verifier changes a JNE to JE and independently changes the row field
displacement from 0x50 to 0x58 after digest validation in memory. Both must
fail on the specific decoded operand or branch. The imported artifact is
never changed. Doctor reported analysis ready and exact rebuild unavailable.
