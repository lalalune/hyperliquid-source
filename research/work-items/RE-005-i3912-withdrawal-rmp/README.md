# RE-005 #3912 · VoteEthFinalizedWithdrawalAction in MessagePack

Component action-wire. Linux x86-64 node #115. ELF VAs, half-open FDEs.
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source df04e8870d. Can the same hash field model explain both
caller-only entries in the [inventory](../RE-010-node115-action-wire-owned-inventory/candidates.tsv)?

## Evidence

| Action start | Direct call | Payload extent | Raw | Equal outside relocations |
| --- | --- | --- | ---: | ---: |
| 0x2bcbbf0 | 0x2bcc338 | 0x291ad20..0x291b161 | 1009/1089 | 1009/1009 |
| 0x2bce570 | 0x2bcecb8 | 0x291b3e0..0x291b6c3 | 655/739 | 655/655 |

The calls have the same operand offset, 1865. The two compiled Action
symbols have relocations there naming the respective payload writers.
Their sizes are 10614 versus 10613 in the target. They stay unresolved.

In map mode the keys are user, destination, nonce, usd and ethTxHash.
The longer body embeds user at +202, overlaps the two pieces of
destination at +334 and +350, and writes the last byte of nonce at
+480 before the first four at +484. The other keys come from 0x5fe6de
and 0x5ff528. The shorter body uses five RIP-relative key references.
The two address writers use GOT slot 0x64e4d08 twice per body. Its
R_X86_64_RELATIVE target is 0x2eabb50. The final fixed hash goes
through 0x2631270 and 0x26311f0 respectively, distinct from the two
address calls. Neither payload contains a vtable relocation.

## Implementation and comparison

[build.sh](build.sh) uses the MIT serializer and the locked RE-010
rmp 0.8.14 harness. Both builds move the harness display probe into
the library, share the token wrapper with other system payloads and
inline the fixed byte writers. Only the eth_tx_hash type varies.
Using the shared Hash instead of EthTxHash(Hash) yields the two full
bodies. The wrapped control gives 933 and 679 bytes. This supports
a compatible source choice. It does not determine the original type.

The [compact JSON build](../RE-005-i3912-system-send-compact/) uses
a different Units implementation. That vote build also gives 739
bytes for the shorter MessagePack writer, but loads usd before emitting
its key. The first fixed difference is at +216. Here the derived Units
keeps the load after the key. No cross-build identity is assumed.

Two relocation-qualified windows, zero raw-equal. The longer body masks
16 PLT32 calls, two GOTPCREL calls and two PC32 strings. The shorter
masks 14 PLT32 calls, two GOTPCREL calls and five PC32 strings. Each
operand is four bytes with addend -4. [bodies.bin](bodies.bin) stores
both complete object bodies. [comparison.json](comparison.json) records
hashes, raw differences, all operands, controls and helper bodies.
For both writers and five helpers the CIE and CFI agree with no padding
difference and no LSDA. Replay rejects changes at both boundaries,
an opcode, a key or a fixed register byte and a truncated body.

## Reproduce

Run from the repository root with git history including df04e8870d,
Rust 1.95.0 for Linux x86-64 and cached locked dependencies.
[offline.log](offline.log) records two object builds using the two
locked dependency directories from the [priced template builds](../RE-005-i3912-priced-template/).
Omitting the second argument builds the dependencies from scratch.
Neither the harness nor the capture is executed.

```sh
p=research/work-items/RE-005-i3912-withdrawal-rmp
for n in c d; do
  bash "$p/build.sh" "work/withdraw15$n"
  python3 "$p/check.py" --objects "work/withdraw15$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

All 16 direct calls in the longer body agree at their destinations
outside the helpers' own relocations, including the reserve, integer,
string and hex writers. Only the final hex helper matches among the
14 direct sites of the shorter writer. The map and array headers
have 672 versus 713 bytes each, the string writer 1101 versus 1184,
the integer writer 415 versus 658. The indirect hex conversion has
558 versus 398. Nested data and callee closure, final linking and
whole-component identity remain open. No helper credit or gate change.
Next vary codegen-unit placement of the borrowed integer writer.
