# RE-015 / #3921 / Cancellation of embedded user-role and auction queries

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Agent `bx_f8vypmgd_agent-4`, Slice B. Addresses are ELF VAs. Can the Rust service model
explain the two unresolved destructors reached by states 25, 26 and 32?

| Complete FDE | Service states | Rust method | Bytes | Old raw matches | New raw matches | Other differences |
| --- | --- | --- | ---: | ---: | ---: | ---: |
| 0x29e9b80..0x29e9c0a | 32 | user_role | 138 | 122 | 126 | 0 |
| 0x29e9c80..0x29e9d09 | 25, 26 | auction | 137 | 116 | 125 | 0 |

## Observations

The existing same-extent census compared unrelated Rayon drops at both addresses.
Neither qualified. The two entries remain inline under the Info API component with the original IDs
and full previous rows in `prior_candidate`. The original census, records 1088 and
1089, remains unchanged. This adds 275 first-party relocation-qualified bytes,
13 raw-equal positions and zero newly compared whole-node bytes. No raw-equal FDE.

The parent at `0x29ebca0` dispatches states 25 and 26 to +53 and state 32 to +175.
Both blocks add 0xd0 to the future pointer and tail-jump to the corresponding child.
The verifier checks these edges against the separate poll comparison at `0x29738e0`.
It binds the child symbols to the same destinations as the poll's cleanup calls.

Only child state 3 owns the boxed operation. The role state byte is at +0x6c and
the boxed data/vtable pair at +0x28/+0x30. The auction state byte is at +0x28 and
the pair at +0/+8. Both paths test the vtable drop slot and skip deallocation when
the size is zero. If the indirect drop unwinds, the landing pad performs the size
check again. The two LSDA rows per child agree with the object, including pads at
+85 and +84 respectively.

The only masks per body are two four-byte GOTPCREL displacements to the
`_rjem_sdallocx` slot at `0x64df4a0` and one four-byte PLT32 displacement to
`_Unwind_Resume` at `0x63f0a50`. No table or literal references occur in the children.

## Counterexamples and limits

The same build produces 138-byte `votes` and `load_body` drops with the same
relocation shape but differences at offsets 7/14/18 and 7 respectively.
The 137-byte `spot_meta` drop is identical to `auction`. The parent edge identifies
the auction use. Byte equality alone cannot identify the original type or rule
out other uses. The concrete boxed implementations and full unwind metadata
remain open. No identity gate changes.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0. The comparison rebuilds the locked batch 11
  source from `e3e3cf9f6e` with thin LTO, opt-level 3, 16 codegen units and overflow checks.
  The service drop packet provides the dispatch and poll checks.
- Proof of change: [records.json](records.json) records both complete comparisons, all
  displacement fields, variants and call sites. [bodies.bin](bodies.bin) holds unlinked Rust sections.
- Runtime logs: [offline.log](offline.log) includes the offline rebuild, controls and tests.
  No captured executable ran.

~~~sh
python3 research/work-items/RE-015-i3921-info-api-role-auction-drops-115/verify.py --rebuild --self-test
python3 -m pytest -q tests/test_info_api_role_auction_drops_115.py tests/test_audit_i3929_harness_same_extent_census_115.py
(cd research/work-items/RE-015-i3921-info-api-role-auction-drops-115 && sha256sum -c MANIFEST.sha256)
~~~
