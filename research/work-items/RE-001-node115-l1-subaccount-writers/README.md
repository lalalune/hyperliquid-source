# RE-001 #3929 · SubAccount MessagePack writers at 0x274bfc0 and 0x274c270

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs with exclusive ends. Base and catalogue snapshot
`bc2c5939fd65519c7c9d004434d0c01b1e65ec95`. Static only. This packet
tests the [earlier Address hypothesis](../RE-001-i3925-lower-subaccount-address-ser/README.md)
against both writer branches. No gate change.

## Evidence

The graph in [inventory.log](inventory.log) has one incoming caller for
each writer and no function-pointer slots for either. 0x274c780 calls
0x2248b10..0x2249947. That function has five E8 sites to 0x274bfc0
and three to 0x274c270. The caller remains unallocated, consistent with
the [generic ledger entry](../RE-001-i3925-vaults-owner-ledger/ledger.tsv).
Both writers take a record in rsi with the two address fields at +24 and
+44. Both pass the seven bytes at 0x5ed201 (`Address`) twice. The first
checks the serializer flag at +27, selects 0x83/0x93 and writes the key
bytes inline. The second checks +11 and references n, s and m at 0x5f66ce,
0x5f687a and 0x5f6d13. These observations support the SubAccount derive
and the two different writer types in [rows.rs](rows.rs). The source
names and exact config type are inferred. Vec with StructMapConfig and
Vec with DefaultConfig emit equal row bodies in this build. Only the latter
is selected for comparison. Each target extent is counted once.

| FDE | Inferred role | Raw equal / bytes | Equal outside relocations |
|---|---|---:|---:|
| 0x274bfc0..0x274c26e | Vec writer | 638/686 | 638/638 |
| 0x274c270..0x274c3fb | FallibleWriter | 343/395 | 343/343 |
| 0x226e3e0..0x226e4bb | Vec newtype | 204/219 | 203/203 |
| 0x2277b70..0x2277c4b | FallibleWriter newtype | 204/219 | 203/203 |
| 0x231e050..0x231e0de | reserve | 130/142 | 130/130 |
| 0x25e7670..0x25e7939 | map length | 687/713 | 685/685 |
| 0x25e7940..0x25e7c09 | array length | 687/713 | 685/685 |

Only the first two are new vaults entries. The other five already have
dependency registrations. The two newtype helpers have 10 and 11 caller
FDEs and use GOT 0x64e4d08 to reach 0x2eabb50. Each helper is selected
by the compiler symbol of its own caller, including the writer type.
Each of the seven bodies matches its own compiled STT_FUNC and FDE,
including the unwind comparison with no LSDA sites. [comparison.json](comparison.json)
keeps all raw bodies, binding records, controls and gaps. The only masks
are the object's 50 four-byte PC32, PLT32 and GOTPCREL fields, addend -4.
No placement. The two new rows contain 25 fields. Redirecting each field
passes a masked comparison and changes its decoded destination. Code
mutations fail. The two write_str symbols differ in extent in this build
(532 vs 650 and 1270 vs 1184). The catalogue already compares both by
other builds. Transitive helpers, original build partition and placement
remain unresolved.

## Implementation and controls

[build.sh](build.sh) reuses the MIT H160 conversion from the earlier
probe as a separate library. It uses the locked RE-008-alt-vault-oracle-meta
dependencies, including serde 1.0.229 and rmp 0.8.14. The stock rmp-serde
1.3.0 build gives 726 and 412 bytes, inlining the conversion path.
In a temporary copy only, marking serialize_newtype_struct inline(never)
retains the observed out-of-line calls and gives the two full matches.
This is a probe setting. The target does not establish the original
attribute. The separate hex library also preserves the indirect calls
in the newtype helpers. Changing m to z changes byte 301 in the Vec body.
It leaves the other text equal under the mask but fails the literal
check at operand 261. Two clean builds agree including negative results.

## Denominator update

Apply [delta.tsv](delta.tsv) by start after the
[lockup inventory](../RE-001-node115-l1-vault-lockup/README.md) and filter
to these eight owners. Use the existing base list and prior deltas in that
packet. The snapshot replaces catalogue rows, retains packet-only evidence
and reopens withdrawn comparisons. Nineteen partial extents are excluded.

| Provisional allocation | FDEs | Raw | Relocation only | Failed | Open |
|---|---:|---:|---:|---:|---:|
| action-wire | 3880 | 764 | 3100 | 0 | 16 |
| action-dispatch | 673 | 29 | 580 | 3 | 61 |
| exchange | 711 | 247 | 456 | 0 | 8 |
| orderbook | 1093 | 232 | 857 | 0 | 4 |
| risk | 860 | 365 | 484 | 6 | 5 |
| assets | 678 | 120 | 554 | 0 | 4 |
| fees | 369 | 76 | 290 | 3 | 0 |
| vaults | 253 | 125 | 127 | 0 | 1 |
| Total | 8517 | 1958 | 6448 | 12 | 99 |

The typed vaults proposal remains **200** (67 raw, 116 relocation-only,
17 open), overlapping the allocation at 172 starts. Do not add these
counts. [residual.tsv](residual.tsv) gives the union of 111 failed or open
allocation members and 17 typed gaps, sharing 0x366a620. Eight failures
differ in extent and four in aligned bytes. The graph still reaches 3684
other FDEs, including tentative vtable tails. Ownership, shared-source
and placed comparisons still need review. Next resolve the 0x366a620
subaccount operation from its three callers and Location 0x6468aa8.

## Replay

From repository root on Linux x86-64, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0, opt-level 3, overflow checks on, 16 codegen
units with rustc local ThinLTO. No target or probe executed.

```sh
p=research/work-items/RE-001-node115-l1-subaccount-writers
bash "$p/build.sh"
python3 "$p/writers.py" >work/l1-subaccount-writers/offline.log
cmp "$p/offline.log" work/l1-subaccount-writers/offline.log
python3 "$p/closure.py" >work/l1-subaccount-writers/inventory.log
cmp "$p/inventory.log" work/l1-subaccount-writers/inventory.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_writers.py"
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_action_dispatch_order_batch_and_validator_vote_115.py
make verify catalogue-check reproduce
```
