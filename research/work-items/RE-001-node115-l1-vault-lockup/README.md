# RE-001 #3929 · The required duration in Vault

Static Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Catalogue revision
`462f108ff5c1b5aade269560218921a642282678`. The question is whether the
13-field decoder requires lockup_duration and whether that explains the
remaining compiler difference in its full FDE.

## Findings

At 0x498ca00..0x4990772 the map path loads the 15 bytes at 0x90e3e7
(`lockup_duration`) at 0x498e650 and calls the Duration missing-field
specialization at 0x56568c0 from 0x498e664. The field name occurs again
at 0x498fb15. The sequence path branches from 0x498f7a4 to 0x49903ec,
loads 8 into esi and calls invalid_length at 0x47d2d20 from 0x4990404.
The observed lengths are 0 through 8 and 10. The expected description
at 0x6497918 points to `struct Vault with 13 elements`. The formatter
slot at 0x6497910 points to 0x5c4f180. Location records for rmp-serde
decode.rs match by line and column with different build paths and lengths.

The [earlier probe](../RE-008-alt-vault-oracle-meta/README.md) supplied
a 345600.0 default. [build.sh](build.sh) works on a fresh copy using
the [Parent struct variant](../RE-001-node115-l1-vault-reader/README.md)
in both builds. Keeping the default gives 15,700 bytes, no invalid_length
for 8 and no missing-field Duration call. Removing just that attribute
gives 15,730 bytes, all ten lengths and the missing-field call.
This supports required lockup_duration in this reader. The default
behavior of unrelated creation paths and exact source spelling remain open.

[comparison.json](comparison.json) retains the raw source, target, negative
body, symbol references, differences, destination groups and exception data.
Two clean builds agree. **14,843 raw equal bytes and 14,782/14,782 outside
relocations**. The only mask is 237 four-byte fields from the emitted
object, 109 PC32, 93 PLT32 and 35 GOTPCREL. No placement. Removing each
mask separately exposes a difference. Four code mutations fail and four
operand mutations pass the masked comparison but move the destination.

66 symbols each resolve consistently to one observed base after accounting
for the addend. The four PC32 references into 0x84b9bc select tables at
byte offsets 0, 900, 972 and 1872. All 482 table PC32 records name this
function's text section. The signed entry plus its table base lands at
the same instruction offset as the object addend minus the entry's offset
within that table. The verifier compares the literals, table headers,
relative pointers, memcpy import and _Unwind_Resume PLT slot. It checks
call boundaries and specific symbol roles including Duration, the two
field visitors and both VaultRelationship calls. It does not independently
prove every callee identity. The [unwind comparator](../../../tools/unwind_compare_115.py)
agrees on range, CFA, CIE, personality, type entries and 297 bytes of LSDA
including 47 call sites after resolving link pointers.

[edges.tsv](edges.tsv) gives callers and outgoing endpoints. The two
incoming E8 instructions are at 0x4899ae2 and 0x59909a7. No non-GOT data
slot was found. The calls at 0x498d9ca and 0x498f821 both reach 0x4add620,
whose copied-byte branch reaches 0x4d62e90. Count each FDE once. Following
the [typed ledger](../RE-001-i3925-vaults-owner-ledger/ledger.tsv), assign
the decoder with inlined Vault derives to vaults, keeping the shared
generic 0x4add620 in vendored crates. Source module ownership is inferred.

## Denominator update

Apply [the 252 changes](delta.tsv) by address after the
[envelope list](../RE-001-node115-l1-envelope/members.tsv) and
[vote delta](../RE-001-node115-l1-votes/delta.tsv). Filter the resulting
owners to the eight below. The newer snapshot replaces older registrations,
keeps packet-only evidence and marks withdrawn comparisons open, including
77 action-wire rows. The two new vaults results are overlaid once.
19 partial extents are excluded by the inherited catalogue check.

| Allocation | FDEs | Raw | Relocation only | Failed | Open |
|---|---:|---:|---:|---:|---:|
| action-wire | 3888 | 764 | 3039 | 0 | 85 |
| action-dispatch | 674 | 29 | 581 | 3 | 61 |
| exchange | 710 | 247 | 455 | 0 | 8 |
| orderbook | 1088 | 232 | 852 | 0 | 4 |
| risk | 863 | 365 | 487 | 6 | 5 |
| assets | 671 | 119 | 548 | 0 | 4 |
| fees | 362 | 76 | 283 | 3 | 0 |
| vaults | 251 | 125 | 125 | 0 | 1 |
| Total | 8507 | 1957 | 6370 | 12 | 168 |

[Inventory log](inventory.log) includes the graph walk using the earlier
bridge and runtime boundaries. 3,748 other FDEs are reachable, including
uncertain vtable tails. Eight failures differ in extent and four in bytes.
The **typed vaults proposal remains 200** with 67 raw, 113 relocation-only
and 20 open. It overlaps the vaults allocation at 170 starts. Do not add
the two counts. The other proposals are provisional allocations. Prior
placed and shared-source classifications still need review. No gate
change. Next identify the caller at 0x5990870 and test the lockup finding
against the uncompared Vault readers at 0x1aec430, 0x1ec1710 and 0x3feb630.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, rustc 1.95.0
(59807616e), Cargo offline with the locked RE-008-alt-vault-oracle-meta
workspace, rmp-serde 1.3.0, serde 1.0.229, release ThinLTO, overflow checks,
four codegen units. From repository root, no captured executable invoked.

```sh
p=research/work-items/RE-001-node115-l1-vault-lockup
bash "$p/build.sh"
python3 "$p/lockup.py" >work/l1-vault-lockup/offline.log
cmp "$p/offline.log" work/l1-vault-lockup/offline.log
python3 "$p/closure_lockup.py" >work/l1-vault-lockup/inventory.log
cmp "$p/inventory.log" work/l1-vault-lockup/inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_lockup.py"
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_action_dispatch_order_batch_and_validator_vote_115.py
make verify catalogue-check reproduce
```
