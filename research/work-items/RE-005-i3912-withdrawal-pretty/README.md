# RE-005 #3912 · Pretty JSON for VoteEthFinalizedWithdrawalAction

Component action-wire. Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base ac8cc8bcb8, independent MIT payload source df04e8870d.
Can the two address fields share an outlined hex encoder while the
amount and nonce take different integer paths?

## Evidence

The [Action call census](../RE-005-i3912-action-enum-calls/operands.tsv)
records arm 47. The E8 at 0x2bc9ca4 in 0x2bc95f0..0x2bcbbe1 reaches
0x291b170..0x291b3d9. The compiler's Action relocation at +1717 names
the corresponding payload. Its caller has 9714 bytes against 9713.
The complete payload FDE agrees at 534/617 raw positions and all 533
outside relocations. Only this payload receives credit.

The tagged header receives a 32-byte name and five fields. State 2
propagates the header error. State 1 at 0x291b1ca takes the syntax
error path with code 10. The user and destination keys call 0x26077c0
at 0x291b1e1 and 0x291b268. Each separator requires two free bytes.
The writer stores 0x203a little endian and zeroes 42 bytes for the
20-byte input. Successful address writes set serializer byte +32.
An invalid state following either key branches to 0x291b372.

| Key | Payload offset | Value call | Destination | Equal outside relocations |
| --- | ---: | --- | --- | ---: |
| user | 48 | 0x291b246 | 0x2630fd0 | 232/232 |
| destination | 68 | 0x291b2cd | 0x2630fd0 | shared |
| nonce | 32 | 0x291b2f3 | 0x25a3fb0 | 219/219 |
| usd | 40 | 0x291b316 | 0x259bc50 | 226/226 |
| ethTxHash | 0 | 0x291b338 | 0x258f0a0 | 174/174 |

The end and reserve helpers also match, as do the syntax and panic
functions reached through relative GOT relocations at 0x64e0b08 and
0x64df730. CIE and CFI match for these eight unique helpers and the
payload. Only the syntax helper has an LSDA, matching over 24 bytes.
The panic location at 0x6433bb0 references serde_json/src/ser.rs.
Line 664 and column 42 agree. File path lengths differ, 59 versus 29.

## Implementation and comparison

[build.sh](build.sh) compiles the locked RE-010 harness with 12 codegen
units for the payload library and ThinLTO driver. It marks serialize_key
in a scratch copy of vendored serde_json 1.0.154 and the library's
serialize_raw as inline(never), and the fixed-size serializers as
inline(always). No vendor source in the checkout changes. The model
uses Hash for the final field. With Address for both accounts and
derived Units, the control gives 595 bytes. H160 and Plain<H160>
give 617 with the same derived Units. The outer writer then matches,
but the usd entry has 251 bytes. Switching only usd to u64 keeps the
same outer bytes and recovers the 258-byte callee. The original wrapper
types and compiler partition remain unknown.

[comparison.json](comparison.json) records both controls, helper bodies,
relocations, operand targets and raw differences. [bodies.bin](bodies.bin)
is the unmodified object section for the payload. The comparison masks
eight PC32 data references, eleven PLT32 calls and two GOTPCREL calls,
each four bytes with addend -4. Seven byte strings agree, including
the panic message. The checker rejects mutated literals, the first
and last bytes, call opcodes, interior changes and truncation.

## Reproduce

From the repository root on Linux x86-64 with pinned Rust 1.95.0,
Python 3, git history and locked dependencies cached offline, run

```sh
p=research/work-items/RE-005-i3912-withdrawal-pretty
for n in c d; do
  bash "$p/build.sh" "work/v17$n"
  python3 "$p/check.py" --objects "work/v17$n"
done
python3 "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) records two fresh object builds using the
optional separate dependency directories from the
[priced template builds](../RE-005-i3912-priced-template/).
The scratch packet directory was work/proof17. Neither the harness nor
the captured executables ran.

## Remaining gaps

Ten of thirteen call sites reach matching bodies outside relocations.
The header at 0x260fcc0 is 784 bytes versus 513 compiled. The two
key calls reach a 520-byte function versus 522 compiled. The
[evmRawTx comparison](../RE-005-i3912-action-evm-pretty/) reproduces
these in another configuration. Nested calls, panic data, final linking
and component identity remain open. No payload vtable operand was seen.
No helper, twin or gate credit. Next test the shared escaping and
formatting paths against the two-byte key writer length difference.
