# RE-001 #3929 · VaultUserState pretty JSON writers

Linux x86-64 hl-node #115 at artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs and exclusive ends. Source and catalogue revision
`53e331988e8d25996765dfb62ea4a65989809ac9`. Static only. No gate requested.

## Evidence

The [earlier rebuild](../RE-001-i3925-vaults-user-state-json/README.md)
matched the 702-byte writer at 0x28ba7f0. Its operand at +208 goes to
serialize_entry. These two copies instead call serialize_key at +204,
write a colon and space, load the signed field at +0x10 and call a
separate writer at +273. The 12-byte time fields begin at +0x18 and
+0x24. The four one-byte keys at operands +85, +189, +285 and +410
are o, n, v and l. The ownership field calls the corresponding
FollowerOwnership writer, which independently matches in each case.

| FDE | Sole observed caller and E8 site | Ownership | Signed writer | Raw | Outside relocations |
|---|---|---|---|---:|---:|
| 0x44a7170..0x44a7463 | 0x4610af0 at 0x4610edd | 0x44a6f30 | 0x41d5380 | 671/755 | 663/663 |
| 0x4d7f660..0x4d7f953 | 0x5061db0 at 0x506219d | 0x4d7f170 | 0x51325f0 | 677/755 | 663/663 |

[inventory.log](inventory.log) records both calls, all direct and GOT
targets, and the existing allocations. Neither writer has a non-GOT
RELATIVE slot in this graph. Allocate the derives to vaults by the
[typed ledger](../RE-001-i3925-vaults-owner-ledger/ledger.tsv), retaining
both collect_seq callers as library generics. Field meanings and Rust
types remain inferred. Count two distinct FDEs and one object shape.
The two copies share the panic targets but have six different direct
call destinations each.

## Implementation and comparison

[build.sh](build.sh) reuses the MIT harness and Cargo.lock above with
rustc 1.95.0, ThinLTO, release overflow checks, four binary and two vlt
codegen units, serde 1.0.229 and serde_json 1.0.152. It changes two
inline attributes in a scratch copy of serde_json/src/ser.rs. Keeping
Formatter::write_i64 out of line alone yields 764 bytes. The value
loads at +224 before reserving delimiter space, causing an extra spill
and reload on the slow path. Inlining SerializeMap::serialize_value
as well yields the observed load at +265. These attributes describe
the probe only. No node source attribute or original partition is known.

[states.py](states.py) compares both clean builds with the complete
target FDEs. [comparison.json](comparison.json) stores both raw pairs,
the failed control, unwind rows and all bindings. [bodies.bin](bodies.bin)
holds the single unplaced STT_FUNC. Only four bytes per emitted PC32
(7), PLT32 (14) or GOTPCREL (2) relocation per body are masked. All
addends are -4. Only symbol labels lose trailing legacy Rust hashes,
anonymous constant hashes and LLVM suffix numbers for replay across
temporary paths. The CIE and CFI pass the repository unwind comparison.
Neither FDE has LSDA. Separate checks verify all keys, the unreachable
message, the two GOT pointers and the source locations at ser.rs lines
664 column 42 and 2022 column 9. Absolute path prefixes and lengths
differ. A bit flip at each of 663 unmasked offsets fails per copy.
Each of 46 operand mutations passes masked comparison and changes
the resolved destination.

[callees.tsv](callees.tsv) and [callees.json](callees.json) test the
14 distinct helper FDEs against the same builds. Six match outside
relocations, including both SerializeStruct::end bodies and two shared
panic functions. The key, signed integer, collect_str and reserve
functions differ in extent in both copies. The signed writer is 175
bytes here and 474 in each target. All 14 have prior comparisons from
other builds. No extra helper credit. This leaves joint compilation,
deeper helper bindings, unwinding of callees, dynamic dispatch, placement
and whole-ELF equality unresolved.

## Provisional inventories

Apply [delta.tsv](delta.tsv) by start to the
[reader inventory](../RE-001-node115-l1-vault-json/README.md), retaining
only the eight owners below. [inventory_states.py](inventory_states.py)
rechecks extents, updates registrations at the pinned revision, retains
packet-only comparisons and adds these two writers. It excludes 19
partial ranges. Each distinct extent counts once across paths.

| Component | Proposed | Raw | Relocation only | Failed | Uncompared |
|---|---:|---:|---:|---:|---:|
| action-wire | 3892 | 769 | 3108 | 0 | 15 |
| action-dispatch | 675 | 29 | 582 | 3 | 61 |
| exchange | 714 | 247 | 459 | 0 | 8 |
| orderbook | 1096 | 248 | 844 | 0 | 4 |
| risk | 861 | 365 | 483 | 8 | 5 |
| assets | 682 | 120 | 558 | 0 | 4 |
| fees | 376 | 76 | 292 | 8 | 0 |
| vaults | 257 | 125 | 131 | 0 | 1 |
| Total | 8553 | 1979 | 6457 | 19 | 98 |

The separate [typed vaults proposal](../RE-001-node115-l1-votes/vaults.tsv)
has 200 members, 67 raw, 120 relocation-only and 13 open. It overlaps
176 of the 257 vaults allocations. [residual.tsv](residual.tsv) combines
the typed and allocation gaps, sharing 0x366a620. Fourteen comparisons
differ in extent and five in bytes. The graph reaches 3615 other FDEs
before adjudicating table tails and other shared owners. Inherited
comparisons, including placed bodies, have not all been independently
revalidated. Next resolve the 175 vs 474 byte signed writer difference
and the relationship to the two collect_seq callers.

## Registration boundary

These two comparisons remain packet-only here. The integration queue
reported competing vaults-p01 candidates at both addresses. Keep one
catalogue row per FDE. The allocation above and in later deltas uses
the two verified starts once each regardless of the selected candidate.
The original registration script is retained for provenance only.

## Replay

At the repository root with Git history, Python 3.12.3, pyelftools
0.33, Capstone 5.0.7 and the compiler above. No probe or capture runs.

```sh
p=research/work-items/RE-001-node115-l1-user-state
bash "$p/build.sh"
python3 "$p/states.py" >work/states.log
cmp "$p/offline.log" work/states.log
python3 "$p/callees.py" >work/callees.log
cmp "$p/callees.log" work/callees.log
python3 "$p/inventory_states.py" >work/inventory-states.log
cmp "$p/inventory.log" work/inventory-states.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
make catalogue
python3 tools/byte_window_overlaps.py
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_action_dispatch_order_batch_and_validator_vote_115.py
make verify catalogue-check reproduce
```
