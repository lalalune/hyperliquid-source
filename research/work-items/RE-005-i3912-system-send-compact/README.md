# RE-005 #3912 · Compact JSON for SystemSendAssetAction and VoteEthFinalizedWithdrawalAction

Component action-wire. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, half-open .eh_frame extents. Reference df04e8870d.
Can two payload writers share the same address and amount helpers
while distinguishing the token and nonce writes?

## Evidence

The [Action call census](../RE-005-i3912-action-enum-calls/operands.tsv)
points to the call at 0x2bd1469 in 0x2bd0ef0..0x2bd34e1.
The displacement at +1402 reaches 0x290d800..0x290d9b4. At this
offset the compiled Action relocation names the selected payload
serializer. The caller is 9714 bytes against 9713 and stays unresolved.
The [earlier reuse audit](../RE-005-node115-reuse-callee-audit/table.json)
distinguishes the 528-byte sibling at 0x290de40. It gets no credit here.

The writer passes SystemSendAssetAction at 0x5ffc46, length 21 and
field count 6 to 0x26101a0. The tag check at 0x290d829 returns the error
for state 2. State 1 branches to 0x290d996. Each field call tests the
return value and propagates a nonzero result before continuing.

| Key | Payload offset | Call site | Callee | Raw equal | Equal outside relocations |
| --- | ---: | --- | --- | ---: | ---: |
| destination | 48 | 0x290d873 | 0x259da10 | 384/418 | 382/382 |
| fromSubAccount | 68 | 0x290d89d | 0x25979f0 | 472/510 | 470/470 |
| sourceDexOrSpot | 0 | 0x290d8c6 | 0x2592590 | 523/569 | 521/521 |
| destinationDexOrSpot | 16 | 0x290d8f4 | 0x2592590 | same callee | same callee |
| token | 32 | 0x290d922 | 0x25a0120 | 450/492 | 448/448 |
| wei | 40 | 0x290d94f | 0x2599a10 | 450/492 | 448/448 |

The same Action function calls 0x291b6d0..0x291b853 at 0x2bd15a4.
The object relocation at +1717 names VoteEthFinalizedWithdrawalAction.
The vote build gives a 9702-byte caller. Its child references the
name at 0x457ea0 and passes five fields.

| Key | Payload offset | Call site | Callee | Raw equal | Equal outside relocations |
| --- | ---: | --- | --- | ---: | ---: |
| user | 48 | 0x291b743 | 0x259da10 | shared | shared |
| destination | 68 | 0x291b76d | 0x259da10 | shared | shared |
| nonce | 32 | 0x291b797 | 0x2590e90 | 444/486 | 442/442 |
| usd | 40 | 0x291b7c5 | 0x2599a10 | shared | shared |
| ethTxHash | 0 | 0x291b7ee | 0x2599420 | 396/430 | 394/394 |

Both payloads use the same exits. The closing brace comes from 0x5fe6ef through 0x2317660. The exceptional
paths at 0x290d9a8 and 0x291b847 call through GOT slot 0x64e0b08. Its R_X86_64_RELATIVE
addend selects 0x5c54800. The object names serde_json Error::syntax.
Both callees match outside relocations. The error helper has a matching
24-byte LSDA. CIE and CFI agree for all 20 bodies checked, with no
padding difference. The remaining 19 have no LSDA.

## Implementation and comparison

[build.sh](build.sh) uses an isolated copy of the MIT RE-010 serializer
and the locked rmp0814 harness with serde_json 1.0.154. The unchanged
source at this revision produces 394 bytes with an outlined token
serialize_field at operand +268. Earlier trials at other settings
produced 413 bytes. The decoder's TokenNumber(usize) alone also gave
394. Sharing the Nonce wrapper used for other numeric token fields
keeps the key and field call here. This is a u64 layout model. The
original type name and meaning of its Rust wrapper remain unknown.

Placing the existing Displayed formatter in the serializer crate
leaves format_escaped_str_contents outlined. Inlining the fixed byte
writer gives the two address helpers direct calls to the hex writer
at 0x26310e0. Marking serialize_raw itself inline(never) in a trial
instead produced indirect calls and helpers of 419 and 511 bytes.
The derived control matches the outer body but its token and wei
helpers each have 486 bytes. With inlined serialize_u64 calls on both
wrappers the value loads precede the colon write, matching both
492-byte helpers. The five distinct field writers and both exits
match in this one build. No original compiler partition is inferred.

The vote build uses the shared fixed 32-byte Hash instead of a separate
EthTxHash wrapper and keeps the derived Nonce implementation. This
emits the ethTxHash key in the writer and loads nonce after the colon
write. The direct build's vote control has 364 bytes. Changing just
the hash gives 387 bytes but still a 492-byte nonce helper. Keeping
the derived Nonce in the vote build restores the 486-byte helper.
The two configurations do not establish a single linked type graph.
The checker compares the shared callee bodies across builds.

Two registered windows, zero raw-equal bodies. The 436-byte writer
matches 368 bytes raw and all 368 outside 17 four-byte relocations
with addend -4. Eight PC32 literals, eight PLT32 calls and one GOTPCREL
call are checked against their destinations. The 387-byte vote writer
matches 327 bytes raw and all 327 outside seven PC32, seven PLT32
and one GOTPCREL field, also four bytes each with addend -4.
No vtable operand occurs in either writer.
[comparison.json](comparison.json) preserves the raw differences, hashes,
operand records and unwind bytes. [bodies.bin](bodies.bin) holds the
two writers followed by 18 supporting bodies. Only the writers are registered.
Negative controls change a literal, truncate the body and flip bytes
at both boundaries, the token address calculation and both call forms.

## Reproduce

Run at the repository root on Linux x86-64 with Rust 1.95.0, the
reference commit and cached locked dependencies. No executables from
the capture or harness are run. [offline.log](offline.log) records two
independent object builds with the two existing locked dependency
directories from the [priced template builds](../RE-005-i3912-priced-template/).
Omitting the optional second argument rebuilds those dependencies.

```sh
p=research/work-items/RE-005-i3912-system-send-compact
for n in c d; do
  bash "$p/build.sh" "work/compact15$n"
  python3 "$p/check.py" --objects "work/compact15$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

Fifteen of seventeen call sites match outside relocations. The header helper
has 474 bytes against 467. Its [separate comparison](../RE-005-node115-tagged-serializer-struct/)
uses another build. Four inner writers and five panic or allocation
error helpers match. Both escape tables and the decimal digit pairs
agree. The two u64 decimal writers reference separate digit tables
and panic locations and receive no additional credit.

The reserve helper has 127 bytes against 142, ErrorImpl cleanup has
45 against 239 and to_hex_raw has 558 against 398. The full panic
locations, allocator, memcpy, unwinder, deeper calls and final linked
relocations remain open. Next test whether placing the struct header
and its tag writer in the same codegen unit preserves the field matches.
No whole-component identity or gate change.
