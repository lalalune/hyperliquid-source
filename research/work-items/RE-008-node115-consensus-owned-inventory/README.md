# RE-008: caller- and source-backed consensus function inventory

- **Component:** consensus (issue #3926). **Target:** node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`, read as data.
- **Claim status:** extents, source paths and references are observations. Ownership is an inference, stated per
  class. No gate changes. `total_function_windows` stays null, because 234 rows have no decided owner.

## Result

The set has 1,118 functions (snapshot of the live registry, 2026-12-18). [inventory.tsv](inventory.tsv) holds the 727 in
the first three classes, which `tools/catalogue.py` counts as consensus scope. [candidates.tsv](candidates.tsv) holds the
other 391. The set starts from the consensus byte windows, the functions that name a `node/src/consensus/*.rs` panic
location, and two lists of leads ([leads.tsv](leads.tsv)). It then adds every function whose callers are all in the set,
until nothing changes. Last, it checks every function in the image against the variant and field names of the consensus
types in [types.tsv](types.tsv), and every undecided row against the generic helpers in [generics.tsv](generics.tsv) and against the proved owners of the
RE-001 owner table.

| Class | Functions | Bytes | What the evidence shows |
| --- | ---: | ---: | --- |
| `registered` | 693 | 280,201 | compared window credited to consensus when the snapshot was written |
| `source-path` | 30 | 163,868 | names a consensus source file and no file of another l1, node or API module |
| `type-strings` | 4 | 31,334 | its `.rodata` operands start with at least 90% of the variant names, or of the field names, of a consensus type in [types.tsv](types.tsv) |
| `inlined-into-other` | 2 | 32,736 | names consensus files and others, has more distinct panic Locations in the other first-party files, and no caller in the set |
| `caller-only` | 129 | 91,189 | every caller is in the set; no source path |
| `generic-instance` | 12 | 23,232 | as `caller-only` or `lead`, but calls a generic helper of another component listed in [generics.tsv](generics.tsv) |
| `library-instance` | 50 | 72,153 | as above, but names a library or vendored source file |
| `base-instance` | 10 | 9,072 | as above, but names a `base/src` file |
| `lead` | 105 | 60,918 | listed by address only; other callers or none |
| `callers-elsewhere` | 37 | 21,414 | a `lead` with at least one caller, no caller in the set, and every caller a window registered to another component or a dependency |
| `lead-library` | 25 | 33,921 | same, names a library source file |
| `other-source` | 15 | 93,327 | names a source file of another component |
| `owner-table` | 6 | 4,355 | as `caller-only` or `lead`, but the [RE-001 owner table](../RE-001-node115-function-owners/README.md) marks it proved for another owner |

- **Likely consensus:** `source-path`, 30 functions. An inlined helper also leaves its path in the caller, so one
  path is strong but not complete proof.
- **Consensus by type:** `type-strings`, 4 functions (5 matched the type; `0x2e30d40` has since been registered to consensus). [types.tsv](types.tsv) has one type so far, the consensus error
  enum with 46 variants and 19 field names (`QcNoQuorum`, `TcNoQuorum`, `VerifyTcSignature`, `Equivocation`, `BadHeartbeatAckDestination`,
  ...), as recovered by [RE-012 gossip error ownership](../RE-012-node115-gossip-error-ownership/README.md), which found it
  nested as the `Consensus` arm of the gossip error. Observation ([offline.log](offline.log)): `0x25fbb90`, `0x2e30d40`,
  `0x5a2c270` and `0x5a72eb0` each reference all 46 variant names. `0x5a758f0` references 13 variant names and
  all 19 field names (it serializes the struct variants). No other function references more than 5 of the 19
  field names or 4 of the variant names. `0x2e30d40` is reached through a vtable from `0x2e1b6b0`, which names
  `node/src/consensus/state.rs`. Inference: the five are Debug, serialize and decode bodies of that
  enum, and the enum is defined in the consensus module because its variants are consensus checks. This is not
  proof of the defining file. `0x5a2c270` is called only from node-runtime windows (the gossip error Debug), but
  its body is the consensus enum Debug, so it is counted as consensus code.
- **Not consensus, by generic helper:** `generic-instance`, 12 functions. Each calls `0x14c37f0`, the JSON line
  append with a timed flush, which is registered to foundation. [generic_owners.py](generic_owners.py) counts its
  96 callers in the registry: 43 foundation ("JSON line writer, one per record type"), 4 transport, 3 storage, 46 unregistered
  ([offline.log](offline.log), live registry on 2026-12-18). Inference: these 12 are the same writer compiled for a
  consensus record type, so they follow the 43 foundation siblings, as for `library-instance`.
- **Not consensus:** `other-source` belongs to the named file. `library-instance` and `base-instance` are generic
  code compiled for a consensus type; they belong to the defining crate.
  `lead-library` is probably library code too, with weaker evidence.
- **Not consensus, by owner table:** `owner-table`, 6 functions, 4,355 bytes. RE-001 marks all six proved
  `sysroot:core` (five by rule `drop-slot`, the first slot of a vtable, one by `copy` of such a slot; [offline.log](offline.log)).
  This follows RE-001's convention that drop glue belongs to `core::ptr::drop_in_place`; it is a convention, not proof that
  the dropped type is not a consensus type.
- **Not consensus, by inlining direction:** `inlined-into-other`, `0x2af0660` and `0x2cbbbe0` (32,736 bytes). They name 10 and 11
  distinct `node/src/startup.rs` Locations against 6 of `node/src/consensus/server.rs` ([offline.log](offline.log)), and each one's only caller (`0x2aeaef0`, `0x2cb6500`)
  is outside the set; `0x2cb6500` names `node/src/hl_node.rs`. Inference: they are startup async bodies with the consensus
  server constructor inlined, so they belong to the startup file's owner. Functions reached only through them are no
  longer in the set.
- **Not consensus, by callers:** `callers-elsewhere`, 37 functions, 21,414 bytes. These came in only as address leads (nearest
  compared neighbour), name no consensus file, and every caller is registered outside consensus. The registered owners of the
  callers are listed in [offline.log](offline.log). Inference: code called only from other components belongs to them or to the
  dependency; this does not say which.
- **Undecided:** `caller-only` and `lead`, 234 functions, 152,107 bytes. [Component ownership](../RE-001-node115-fde-component-ownership/README.md)
  found one calling component right in only 168 of 1,677 cases, so `caller-only` is a work list, not a count.
- `registered` is credit, not proof of owner. [Owner corrections](../RE-008-node115-consensus-owner-corrections/README.md)
  moved 177 such windows out on the same day. Between the first snapshot (1,481 functions) and this one, the registry moved windows in and out of
  consensus and registered many set members elsewhere, which removes them from the set.

## Limits

- A function reached only through a register or a table this scan does not see has no caller here. Tables are
  tied to the code that takes an address at most 0x200 bytes before the slot.
- Branch targets are matched by byte pattern against function starts, not by disassembly.
- The class depends on the registry at snapshot time ([registered.tsv](registered.tsv), [frontier.tsv](frontier.tsv)). The check
  reports later registrations and does not fail on them.

## Check

```sh
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/inventory.py --self-test
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/inventory.py --write   # new snapshot
python3 -B research/work-items/RE-008-node115-consensus-owned-inventory/generic_owners.py   # live registry owners
python3 -B tools/run_tests.py --only test_consensus_owned_inventory_115.py
```

Needs numpy. Five altered inputs change the result: a dropped window, a window registered elsewhere, an
added outside caller, a withheld generic helper and a withheld variant-name list. Output: [offline.log](offline.log).

## Next

Decide the 234 undecided rows from type evidence (field names, layouts, matched bodies). Add each recovered
consensus type to [types.tsv](types.tsv) with its definition file. When none is left, the
decided rows give `total_function_windows`.
