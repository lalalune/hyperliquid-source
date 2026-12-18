# RE-001 #3929 · Pretty JSON vote writers LL and YY

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 63143ce47b. Action-wire allocation, vendored-crates dependency,
as for RE-001-node115-pretty-vote-payloads. Static only. No gate change.

## Observations

All addresses are ELF VAs. The s3 ledger has empty attribution for
both complete .eh_frame extents. The dispatcher FDE 0x46b9320..0x46bae39
advances the input by eight in each arm. The table gives exclusive ends.

| Start | End | Tail jump | Tag address | Payload destination | Raw agreement |
|---|---|---|---|---|---|
| 0x4595500 | 0x45958b3 | 0x46b93ab | LL at 0x7da320 | 0x44bb100 | 880/947 |
| 0x4596460 | 0x4596819 | 0x46ba1c5 | YY at 0x7da334 | 0x46cf1e0 | 879/953 |

The first arm loads LL at 0x46b938a and passes the string in RSI/EDX
and the payload in RCX. Its writer calls the registered OutcomeDeployOperation
serializer. The second arm passes the payload in RSI. Its writer loads YY
at 0x459654c. At 0x45965af it compares the first word through RDI to
0x8000000000000014. Equality writes the four bytes 6e 75 6c 6c at
0x45965cc. Inequality takes the branch to 0x459666a and calls 0x46cf1e0.

The latter callee has a seven-entry jump table at 0x7d7b04. Its arms
reference D, Q, C, P, G, O and E. The E path references token,
technicalStaker, treasuryStaker, treasuryEvmAddress and evmRebalanceContract.
census.py checks the table entries and RIP-relative loads. This supports
the VoteGlobalAction::YY(Option<ValidatorL1VoteAction>) and LL payload
hypotheses in src/node115-alt-trading-action-serialize/src/vote_global.rs.
It does not establish the original discriminants or full type layouts.

Both writers call 0x46708b0 for escaped contents, 0x43bd910 for reserve
and memcpy via 0x64df508. Depth overflow slots 0x64df520 and 0x64df848
resolve to 0x1681da0 and 0x1681e40. The Locations at 0x6493878 and
0x6493848 reference z_vendor/serde_json/src/ser.rs lines 2022 and 2032,
column 9.

## Implementation and controls

The MIT probe adapts the pretty-map-tags build. It appends two wrappers
to a temporary serde_json 1.0.154 copy, forcing inlining of serialize_str,
serialize_newtype_variant and format_escaped_str. These are probe conditions.
Row0 supplies a borrowed out-of-line serializer. Row1 uses Vec and twenty
unit alternatives to model the optional payload niche. Only the two
outer functions count. The stand-in payloads have no identity credit.
Compiling YY alone initially inlined escaping and gave 1,484 bytes.

Two fresh ThinLTO builds agree. bodies.bin retains unmodified object
sections. census.json records hashes, raw differences and all 36 decoded
destinations. Both bodies qualify outside four-byte PC32, PLT32 and
GOTPCREL fields with addend -4. Across 1,900 bytes, 1,759 match raw
and 1,756/1,756 match outside relocations. Neither function is raw equal.
Neither has LSDA. The unwind records agree exactly for LL and up to
trailing CFA padding for YY. A changed entry byte fails comparison,
a changed displacement fails destination binding and a shortened extent
fails unwind comparison. The Rust test exercises null, a present empty
vector and both endpoints of u64 in the stand-ins.

## Reproduce

From the repository root with rustc 1.95.0, Python 3, Capstone and
pyelftools. The script uses locked offline dependencies, opt-level 3,
16 codegen units, overflow checks, path remapping and saved temporaries.
Only independent test code executes.

```sh
p=research/work-items/RE-001-node115-pretty-ll-yy
python3 "$p/census.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation uses census.py --write, register.py --register and
make catalogue. Placement, full helper and data identity, transitive
calls and the enclosing dispatcher remain open. Next compare the
4,744-byte 0x46cf1e0 payload with the tuple and struct variant methods
outlined separately.
