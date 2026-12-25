# RE-009 #3923 ABCI checkpoint token index sequence

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference d906e7bb00 plus the [referral harness](../RE-009-i3923-abci-referral-sequence/)
at Git tree 365e8dfc18430ae7aa0afc13d974b581e4b58924. Does the checkpoint serialize a 16-byte hex identifier
before a word-sized token index, and do both tuple paths pass the same
argument representation?

## Observations

All addresses are ELF VAs. The checkpoint at 0x422ed40 calls 0x3c13960
at 0x422ee82. Its named path at 0x3c13ca8 references the 17 bytes
`token_id_to_token` at 0x7b98aa and calls 0x41c6110 at 0x3c13cb7.
The path takes r15+0x2f8 at 0x3c13cc2. A sentinel test chooses tree
state or a call to 0x4561fe0. Both feed the call at 0x3c13da1 to the
complete .text FDE **[0x4145620,0x4145d7f)**.

At 0x414563a tag 2 selects two pointer spans with a 24-byte step.
The other variant reads a count at +64. The span path advances by 24
at 0x414582e and takes the value at +16. The alternate step calls
0x37c89b0 at 0x4145868. Both serializers prepare a 34-byte buffer
and pass length 16 with zero in r8d through 0x64e4d08 to 0x2eabb50.

| Path | Hex call | String | Index | Tuple end |
| --- | --- | --- | --- | --- |
| Direct | 0x41459e6 | 0x41c6110 | 0x41ce7d0 | 0x41d3f60 |
| Buffered | 0x4145ac5 | 0x41c6610 | 0x41cfc10 | 0x41d4150 |

The direct path loads rdx from [r12] at 0x4145a01. The buffered
path passes r12 at 0x4145aeb and the callee dereferences rdx at
0x41cfcdf. Both reach unsigned writers. The
[JSON visitor](../RE-001-foundation-spot-token-json/) independently
supports the usize inference. These sequence bytes alone do not
distinguish usize from other word-sized unsigned types.

## Implementation and controls

[ids.rs](ids.rs) uses the hybrid map harness and a newtype around
a 16-byte impl-serde key. The probe adds three tuple sequences to
share the usize element methods. It retains a pointer to the buffered
method only. These harness inputs are compiler probes and make no
claim about additional fields in the checkpoint. The local rmp-serde
copy forces inlining of newtype dispatch, compound conversion and
sequence element emission. A plain key in the shared harness gave
2,005 bytes with two extra hex conversions. The wrapped key lets
the byte-only test reject it before conversion.

Removing buffered method retention keeps the 1,887-byte extent but
hoists a word load and changes 57 fixed bytes. A 15-byte key with
the same scratch space and row stride changes only offsets 953 and
1176. The verifier checks the exact differences, every fixed byte,
each bound displacement and both one-byte extent errors.

## Reproduce

Linux x86-64, Rust 1.95.0, Python 3.12, Capstone 5.0.7, pyelftools
0.33. Release opt-level 3, ThinLTO, overflow checks, 16 CGUs,
four jobs, -Csave-temps. serde 1.0.228, rmp 0.8.14, rmp-serde 1.3.0
and impl-serde 0.4.0. Use fresh directories. Locked fetch is optional
with cached dependencies. No linked executable runs.

```sh
p=research/work-items/RE-009-i3923-abci-token-index-sequence
objdump -d -Mintel --start-address=0x3c13ca1 --stop-address=0x3c13da6 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4145620 --stop-address=0x4145d7f artifacts/node/115/hl-node
python3 -B "$p/rebuild.py" work/ids-a --fetch
python3 -B "$p/rebuild.py" work/ids-a
python3 -B "$p/rebuild.py" work/ids-b
python3 -B "$p/verify_ids.py" work/ids-a work/ids-b >work/ids.log
cmp "$p/offline.log" work/ids.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture adds --save to verify_ids.py. From the unregistered
base run `bash "$p/register.sh"` and `make catalogue`.

## Results and limitations

Both builds agree. Of six same-size FDEs only the selected one
matches the complete compiler STT_FUNC outside 15 PLT32, ten
GOTPCREL and one PC32 four-byte operands with addend -4.
1,792/1,887 bytes agree raw and 1,783/1,783 fixed bytes agree.
[census.json](census.json) includes original object and target
bytes, bindings, placed CIE and FDE and 81 matching LSDA bytes.
Source paths differ and inlining hints shift encode.rs 525:17 to
527:17. No vtable reference identified.

[offline.log](offline.log) lists the ten measured direct helpers.
Both string writers, array length, reserve and sequence end match
outside relocations. Following the five-byte tree tail gives 520
vs 552 bytes. Tuple ends and the buffered index differ in length.
The direct index has equal size but differs at fixed bytes. Only
the sequence is registered under ABCI as a vendored-crates dependency,
consistent with the [rmp-serde attribution](../RE-001-node115-vendored-crates-owner-evidence/functions.tsv).
No first-party or helper credit. Final placement, deeper calls,
checkpoint identity and all gates remain open. Next compare the
two index element writers against a shared unsigned writer context.
