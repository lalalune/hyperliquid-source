# RE-005 · Peers address-vector budget at odd index 127

Issue #3929, serialization. Base `4eb101229b88af371f69ea43a662e73ff30392ce`.
Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Does the child decoder in `src/node115-gossip-address-vector` preserve
the Peers cursor and charge when the last scalar fails at the row limit?
The [original replay](../replay.tsv) used one row. The [Peers set packet](../../RE-012-node115-peers-response-set/README.md)
already tested 416/417 rows through sorting. Here we isolate the state before
sorting and exercise the widest accepted encodings on every row.

## Static evidence

[Reader construction](../../RE-005-node115-state-construction/README.md)
and Peers facts L01–L12 and P01–P05 establish the selected 10,000 limit and
outer tag 1. Its wrapper at ELF VA `0x2dd2980` uses a different copy from
the [address-vector packet](../../RE-005-gossip-address-vector-115/README.md).
The following comparisons bind that packet's element and error observations
to the selected route. Addresses are original ELF VAs.

| Region | Peers | Other copy | Equal raw bytes / compared |
| --- | --- | --- | --- |
| Wrapper through vector call | 0x2dd2980 | 0x4de6210 | 23 / 31 |
| Vector | 0x232cd90 | 0x58251a0 | 542 / 578 |
| Element | 0x26e5710 | 0x5aaa460 | 440 / 456 |
| Tag | 0x2cd79c0 | 0x5821150 | 223 / 243 |
| Count | 0x2cd7ac0 | 0x5821250 | 213 / 229 |
| Last scalar | 0x2cd7bb0 | 0x5821340 | 213 / 229 |

The five complete FDE pairs and two wrapper prefixes agree at 1,654 of
1,766 byte positions. [All 28 differing operands](operands.tsv) give the
first byte VA, raw little-endian bytes and destination of each signed
rel32 or RIP displacement. Capstone 5.0.7 x86-64 detail mode identified
these fields on both sides. The offline test reads them independently as
VA + 4 + signed displacement, compares every remaining byte and checks
the FDE bounds. No other fields are masked.

Both element diagnostics read `NodeIp`. All 12 pairs of table entries for
markers 251–254 land at identical reader-relative offsets. In particular
the count and last scalar error calls use slots 0x64e6c40 and 0x64e7f88
on the Peers side versus 0x64e7f78 on the other side. All three have
R_X86_64_RELATIVE addend 0x5822700. The slow paths retain separate
destinations 0x58225c0 and 0x5822710. These bindings preserve the
distinction between the count reader and the field with expected code 5.

## Results and limitations

After the four-unit outer charge, the count costs eight. A precharge of
24 per row precedes the limit comparison. Each successful row refunds
24 and charges 4 + 1 + 8. At 416 rows, the peak is 9,996 and the last
scalar charge brings the total to 5,420 even if the scalar read fails.
Nine count bytes plus 416 rows of 5 + 4 + 1 + 9 bytes consume 7,913
child bytes. At 417 the stored peak is 10,020 and the first tag stays
unread, even when invalid. These are deductions for this selected budget.

The tests cover all eight incomplete payload lengths following marker 253
on row 416. Corrupt markers 254 and 255 leave the marker unread with nine
bytes available and consume it with eight. An in-memory mutation of the
vector multiplier from 24 to 23 fails the paired comparison below the
image hash check. [Offline log](offline.log) records three Python checks
and three Rust tests per profile, up from one Rust test. Build chatter
and empty targets are omitted.

The test supplies the post-tag state directly. Wrapper tails, sorting,
allocation, panic locations, unwind behavior and the source-to-native ABI
remain outside this comparison. No captured execution, compiled-code
identity or gate credit. A next question is which limits reach the second
wrapper through the dispatcher field at offset 0xa60.

## Reproduce

From the repository root with Python 3.12.3 and Rust 1.95.0 on Linux x86-64.

```bash
export PYTHONDONTWRITEBYTECODE=1 CARGO_TARGET_DIR="$PWD/work/target-pr-triage-a"
export CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS=true CARGO_PROFILE_RELEASE_LTO=thin CARGO_PROFILE_RELEASE_OPT_LEVEL=3
python3 -m unittest discover -s tests -p test_node115_peers_budget.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/node115-gossip-address-vector/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node115-gossip-address-vector/Cargo.toml --release
```
