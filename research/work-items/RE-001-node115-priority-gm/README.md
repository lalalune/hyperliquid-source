# RE-001 #3929 · PriorityRateTracker gpc writer

Orderbook, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference f76d25817e. Static analysis only. No gate requested.

## Evidence

All addresses are ELF VAs, ends exclusive. Both rows were empty-attribution
entries in RE-001-node115-fde-residual-ledger-s3. The family signature in
RE-001-node115-foundation-owner-evidence suggested fees or risk. The caller
and literals resolve this ambiguity.

| Parent | Keys gpa,gpc | Call | Writer FDE | gm | Entry writer | Decimal |
|---|---|---|---|---|---|---|
| 0x2baeb50 | 0x60d26e | 0x2baec25 | 0x2baef20..0x2baf126 | 0x60d24e | 0x2590810 | 0x25fba40 |
| 0x3bf00b0 | 0x7bae4a | 0x3bf0185 | 0x3bf0420..0x3bf0626 | 0x7bae2d | 0x4648c20 | 0x46ef580 |

The first parent is registered as PriorityRateTracker in fp-orderbook.
Both parents load adjacent three-byte keys at +0x58 and +0x7f and
pass their field at +0xa0 to this writer at +0xd5. Each writer begins
an object, passes the two-byte string gm and its value address to
serialize_entry, and finishes the object with indentation. Both entries
load one qword at +0x1c and call a 322-byte decimal formatter at +0x50.
The overflow locations are serde_json/src/ser.rs 2022:9 and 2032:9.
These observations support the gpc field and GossipPriorityParams
gm u64 model of RE-001-node115-p08-book-drop/harness/l/src/exch.rs.
Type spelling and the meaning of gm remain inferences. The bound
operands, caller slices, full target hex and frame programs are in
comparison.json. The check covers those direct edges only.

## Implementation and comparison

The MIT probe adapts RE-009-node115-abci-multisig-signers-json's
workspace and retains its extra serialization and reserve users to
keep the generic calls out of line. Only GossipPriorityParams is the
candidate. The surrounding types are probe inputs. Two independent
release builds yield one 518-byte STT_FUNC, stored once. Its two
in-lane placements have 476 and 479 raw equal bytes. Each matches
474/474 outside eleven four-byte RELA fields, all with addend -4.
The comparator checks the gm literal, direct destinations, two panic
locations and three GOT slots, then places observed VA or slot minus
field VA minus four. Both reconstructed placements agree in full.
Addresses come from #115. Neither constitutes an independent link
prediction. CIE, CFA program and range agree, with no LSDA. The
census finds a third matching placement 0x547b120 outside this lane,
excluded from registration.

Flipping the low bit of each target byte rejects equality outside
the fields or against the placed result. Shortening the frame by
one fails the range check. Tests exercise decimal width transitions,
the high bit and u64::MAX. They test the model. The probe entry
helper measures 275 bytes against 258 in the node. No helper credit.
Reserve, panic and memcpy implementations, exact global placement,
other callers, data and vtable closure and whole-node identity remain
open. Next resolve the entry helper code generation difference.

## Reproduce

From repository root, Linux x86-64, Python 3.12.3, Capstone 5.0.7,
rustc 1.95.0 (59807616e), ThinLTO, 16 CGUs (2 for sig), overflow
checks, serde 1.0.229 and serde_json 1.0.154. Use cached locked
dependencies. Only independent Rust tests run.

    set -eo pipefail
    p=research/work-items/RE-001-node115-priority-gm
    (cd "$p" && sha256sum -c MANIFEST.sha256)
    bash "$p/build.sh" i69first
    bash "$p/build.sh" i69second
    python3 "$p/check.py" work/i69first work/i69second | diff -u "$p/offline.log" -
    make verify catalogue-check

For initial registration append --register to the checker command
and run make catalogue. The registration uses vaults_registry_i3925
with the fp-orderbook shard. The checker reuses the object reader and
literal bindings of RE-009-node115-abci-config-readers.
