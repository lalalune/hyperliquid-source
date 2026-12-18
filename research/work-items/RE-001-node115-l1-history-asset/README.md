# RE-001 #3929 · Two copied-byte readers and their calling functions

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and catalogue snapshot `9f757598e451611aa7126ef988a698cb2985461c`.
Static analysis of ELF virtual addresses, exclusive ends. No gate requested.

## Evidence

[allocate.py](allocate.py) finds a single branch caller, no non-GOT
function slot and the same struct description on both sides of each call.
The [graph log](inventory.log) retains caller bytes and every outgoing
branch, address and identified method edge. The two serde derives run on
a sequence of copied bytes in the MessagePack error context. The parent
comparison in [parents.json](parents.json) tests the typed call edges
independently of the descriptions.

* Exchange. At 0x18d6b47, 0x18d5760 calls 0x1872fd0. Both reference
  0x641f780, SettledOutcomeHistory with five elements. Three map fields
  lead to 0x2b64720, 0x2b64600 and 0x2b64cc0, whose Expected methods
  converge on 0x2a8dff0 and the text “a sequenced map”. The two queues
  use 0x264cc00 and 0x264a7d0, converging on 0x26a13f0 and “a sequence”.
  The object parent has the typed call operand at +5096 but measures
  11,449 versus 11,458 bytes. Keep that complete negative in the
  inventory without registering it. Exchange attribution follows the
  [existing history readers](../RE-001-node115-state-json-readers/README.md)
  and the registered default at 0x17fbf60, which also reaches the
  map drop at 0x18903b0. Some history serializers are allocated to risk.
* Assets. At 0x490a55f, 0x49097c0 calls 0x4814520. Both reference
  0x6499938, PerpAssetInfo with four elements. The same build matches
  the registered parent, 6793/7238 raw and 6770/6770 outside fields,
  with the visitor operand at +3488. The PerpCoin vtable at 0x649b678
  leads to 0x4d9c7e0 and “tuple struct PerpCoin”. The +380 and +438
  operands call different 114-byte bodies with identical unlinked code.
  Their vtables at 0x64bc288 and 0x64b7a18 lead to 0x5b08f70 and
  0x5a2f310. Swapping the calls passes the mask and reverses the
  checked descriptions “tuple struct MarginTableId” and “enum MarginMode”.

[control.json](control.json) retains a false match. At 0x47d4cd0 the
647-byte VaultUserState build matches 571/571 outside fields. Operand +40
references 0x64979b8, whose text omits “Vault”. The caller at 0x4973dc0
also references UserState. Withhold ownership and byte credit there.

## Implementation and comparison

The existing MIT [harness](../RE-001-node115-foundation-seqmap-json-visitors/harness)
provides the typed records in the linked alt_state_decode library.
Two clean Cargo builds agree on the retained records. The comparison
files contain compiler and target bytes, relocation offsets and bindings,
frame details and separate helper comparisons. Only unlinked compiler
bytes are in bodies.bin. PC32, PLT32 and GOTPCREL fields are four bytes
with addend -4. Each field mutation passes the mask and changes its
destination. Three unmasked bit flips per body fail.

| FDE | Raw equal | Equal outside fields | Fields | LSDA sites |
|---|---:|---:|---:|---:|
| [0x1872fd0..0x18738d0](exchange/comparison.json) | 2070/2304 | 2060/2060 | 61 | 22 |
| [0x4814520..0x4814846](assets/comparison.json) | 720/806 | 718/718 | 22 | 5 |

The object and target unwind comparison checks CFI and site tuples.
Thirteen history and five asset helper bodies match outside fields,
including two unregistered history drops. No additional helper or
parent registration. The 16-byte Expected display adapter is raw equal.
Path suffixes and line/column match at panic locations. Full paths,
helper relocation and unwind closure, imported implementations, final
link placement, original types and whole-ELF identity remain unresolved.
Within the sets of map and queue helpers the shared descriptions cannot
distinguish all permutations.

## Provisional first-party inventory

[members.tsv](members.tsv) replaces the previous chain of deltas for
lookup. Reconstruct the [prior proposal](../RE-001-node115-l1-vault-twin/README.md),
reopen withdrawn comparisons, apply the snapshot's complete registrations
and add the two visitors and the unequal history parent. Count each FDE
once across all eight scopes. Different emitted copies at separate
addresses remain distinct. Explicit dependencies stop the walk. Inherited
placed and shared-source comparisons still need review.

| Component | Proposed | Raw | Reloc only | Different | Unequal extent | Open |
|---|---:|---:|---:|---:|---:|---:|
| action-wire | 3954 | 716 | 3227 | 0 | 0 | 11 |
| action-dispatch | 690 | 29 | 599 | 3 | 0 | 59 |
| exchange | 719 | 247 | 463 | 0 | 1 | 8 |
| orderbook | 1118 | 299 | 816 | 0 | 0 | 3 |
| risk | 883 | 365 | 494 | 4 | 16 | 4 |
| assets | 707 | 120 | 582 | 0 | 1 | 4 |
| fees | 383 | 76 | 299 | 0 | 8 | 0 |
| vaults | 260 | 152 | 107 | 0 | 0 | 1 |
| Total | 8714 | 2004 | 6587 | 7 | 26 | 90 |

The log gives cumulative reachable counts for direct branches, then
addresses, pointers and vtable headers, then uncertain table tails.
Across 135,313 decoded .text FDEs, 19 partial registrations were excluded
and 3,289 other reachable FDEs remain outside these assignments. Dynamic
dispatch and conflicting ownership prevent a final denominator.
Next compare the 0x18d5760 cleanup blocks and its map drop at 0x1893e40.

## Replay

From the repository root with Git history, Linux x86-64, Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33 and rustc 1.95.0. Locked offline release
ThinLTO with overflow checks and 16 codegen units. No program executed
from the capture or the compiled objects.

```sh
p=research/work-items/RE-001-node115-l1-history-asset
bash "$p/build.sh"
for pair in visitors:offline parents:parents allocate:inventory; do
    python3 "$p/${pair%:*}.py" >"work/${pair#*:}.log"
    cmp "$p/${pair#*:}.log" "work/${pair#*:}.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/register_visitors.py"
make catalogue
python3 tools/byte_window_overlaps.py
make fde-index
python3 -m pytest -q tests/test_identity_readiness_115.py tests/test_component_denominators_115.py tests/test_assets_mapped_inventory_115.py tests/test_exchange_mapped_inventory_115.py tests/test_node115_settled_history_json_admission.py tests/test_node115_settled_outcome_history_text.py
make verify catalogue-check reproduce
```
