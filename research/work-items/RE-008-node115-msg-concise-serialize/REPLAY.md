# RE-001 #3929: Linux replay repair for MsgConcise serialization

Target: Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Bounded question: why does `test_verify_reproduces_records` reject a rebuilt
430-byte MsgConcise serializer whose target comparison passes?

## Reproduction and blocker

Reproduced on `ca525dd2bdd1548890075e17cafe9bb93f36adc2`, in the authorized
Linux checkout, with Python 3.12.3, GNU binutils 2.42 and rustc 1.95.0
(`59807616e1fa2540724bfbac14d7976d7e4a3860`, LLVM 22.1.2,
`x86_64-unknown-linux-gnu`). The scoped test and packet have no differences
between the reported failing revision `7b56eb223` and this base. The original
packet was introduced at `520c442c8`; its records and original observations
remain unchanged.

Command, before and after the repair:

```sh
python3 -B -m unittest discover -s tests -p test_consensus_msg_concise_serialize_115.py -v
```

Before: four tests, three pass and `test_verify_reproduces_records` fails with
`ValueError: records.json` at the final generated-record comparison. This
reproduced twice (92.929 s and 106.349 s). No dependency was missing.

The diagnostic replay rebuilt twice using the unchanged offline locked cargo
command and retained the generated record in ignored `work/replay-17/` without
using `--write`. Its only differences from the historical record were seven
host callee virtual addresses embedded in destination notes:

| Call field offset | #115 target VA (unchanged) | Historical host VA | Replay host VA |
| ---: | --- | --- | --- |
| 91 | 0x5104c10 | 0x1dd40 | 0x1dcf0 |
| 146 | 0x5104f60 | 0x1daa0 | 0x1de40 |
| 201 | 0x5105730 | 0x1de90 | 0x1e0e0 |
| 256 | 0x51049c0 | 0x1e280 | 0x1df90 |
| 307 | 0x5105980 | 0x1e130 | 0x1da50 |
| 362 | 0x51062a0 | 0x1dbf0 | 0x1dba0 |
| 417 | 0x5105e00 | 0x1dfe0 | 0x1d900 |

The current registry has no entries at these seven target starts, so there is
no promotion or registry-status drift to accommodate. The historical and live
notes both say `not registered`.

Observed diagnostic output before the final record rejection:

```text
live 4ec8a50 430 B: non-relocation 342/342 equal, raw 349/430, relocation-qualified
archived body (relocation fields zeroed): dd6c2c3317d4d9895f483e66317b34522748ade6c2ac194f71a4230cb6a17568, raw 349/430
ValueError: records.json
```

The unchanged #115 FDE is `0x4ec8a50..0x4ec8bfe`, with caller `0x510fd4a`.
Its body SHA-256 remains
`6e6e299b5d430f431db10f23e9558c6a7a80f571b6db72373317ac32745adf2f`.
All 22 relocation fields decoded successfully: the seven jump-table entries,
14 strings, and seven calls retained their original target meaning. The two
builds agreed in body bytes and relocation records; all 430 byte-mutation
controls passed. The failure was an incidental host-placement equality check,
not a changed #115 body or a failed compilation.

## Repair and controls

The packet verifier now compares records after normalizing only the seven
host VAs in the call notes. Before this comparison, the existing live decoder
still resolves each call operand to a `serialize_newtype_variant` function
symbol and checks seven distinct #115 FDE destinations. Record normalization
also requires seven distinct, nonzero, syntactically valid host addresses.
It retains the call offsets, target addresses, registry labels, all data
notes, body hashes, extents, relocation records and comparison counts.
`bodies.bin` still requires exact byte equality. The actual host addresses
remain printed in live replay output; no stored evidence is rewritten.

The added test uses the observed address permutation above and rejects changes
to all 22 destination notes, source/target body hashes, extents and a relocation
addend. Duplicate, zero and malformed host addresses are rejected. Existing
manifest, zeroed-relocation archive, 430-byte corruption and two-build replay
tests remain intact.

After: all five tests pass, no skips (74.555 s). This includes the complete
packet replay with two fresh offline locked builds and all existing controls.
`make doctor` passed (`analysis_ready: true`); optional Ghidra and rustc 1.94.1
are absent and unused. Baseline `make verify` passed: 39 imported files, 9,888
packet manifests and 71,928 entries. `make index fde-index` ran only because
these indexes were absent, confirming 135,313 FDEs for the required digest.

## Limits

This repairs replay of one existing window. It adds no implementation bytes,
registry promotion or progress credit. The seven callee implementations,
payload stand-ins, caller attribution and whole-node equivalence retain the
original packet's limits. The historical profile prose is preserved; the
unchanged harness manifest selects codegen-units 16. No captured executable or
compiled harness was executed. Full-suite, catalogue and integration validation
remain assigned to the coordinator.

## Callee registration status (2026-12-17)

A Linux replay at 9b586d10f9 again failed `records.json`: besides the
harness link addresses, the seven call notes now read `registered as
node115-re008-json-writers-<callee>` where the record says `not
registered`, because a later packet registered those #115 FDEs. The
#115 destinations, harness symbols and every other field were equal.
`record_without_link_addresses` now also replaces exactly `not registered`
or `registered as node115-<id>` with a placeholder; any other status text
leaves the note unmatched and the check raises.
