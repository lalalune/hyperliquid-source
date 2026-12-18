# RE-009 #3923: functions reached only through `Exchange<Aux>::abci_hash`

Target: Linux x86-64 hl-node #115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Addresses are ELF VAs. The binary is read as data, never run. Registry and owner columns are a snapshot at ed2bfce786.

## Question

1,352 registered `abci` windows carry a "Root ..." label (root field, map, list, enum and option visitors and their
descriptor constructors). The owner table (RE-001-node115-function-owners) has only `registered-claim` for them: the
label names nothing checkable. Which code reaches them, and what else is reached only from the same place?

## Method (reach.py)

* Edges: direct and GOT-resolved calls and jumps and LEAs of function addresses, from the FDE decoder of
  RE-001-node115-fde-component-ownership; plus an LEA of a trait-vtable-shaped `.data.rel.ro` table (parser of
  RE-009-node115-abci-vtable-census), which reaches every drop and method slot of that table.
* Entries: the three `abci_hash` state-root hashers, already registered under `abci`:
  `0x269a1b0` and `0x4e34ce0` (`Exchange<NoopAux>`, two codegen units) and `0x4e34320` (`Exchange<LiveAux>`), as the
  registered labels name them.
* A function below the entries is "only through the entries" when no function outside the entries' subtree, starting
  from any function without referrers, reaches it without passing an entry.
* Strict set: in addition, every function pointed to by a RELATIVE word outside `.got` and outside a parsed table,
  and every slot function of a table whose own address is stored in data, counts as reached from outside.

## Result (offline.log)

| Item | Functions | Bytes |
| --- | ---: | ---: |
| reached below the three entries | 5,542 | 2,111,316 |
| reached only through the entries | 1,992 | 557,862 |
| strict set | 1,988 | 556,503 |
| "Root ..." labelled windows, all in the strict set | 1,352 | 433,091 |

Strict set by status at the snapshot:

| Status | Functions | Bytes |
| --- | ---: | ---: |
| registered abci | 1,412 | 445,197 |
| registered foundation (dependency) | 285 | 42,762 |
| uncompared, owners.tsv component:abci | 95 | 33,308 |
| uncompared, owners.tsv unknown | 89 | 10,935 |
| uncompared, owners.tsv crate:rayon_core | 11 | 7,135 |
| uncompared, owners.tsv component:info-api | 1 | 4,668 |
| uncompared, owners.tsv sysroot:core | 56 | 4,597 |
| registered storage (dependency) | 9 | 2,637 |
| uncompared, owners.tsv component:action-wire | 9 | 1,310 |
| uncompared, owners.tsv crate:rayon | 1 | 1,248 |
| uncompared, owners.tsv sysroot:std | 3 | 732 |
| registered consensus | 3 | 564 |
| registered foundation | 7 | 388 |
| registered vaults | 1 | 367 |
| registered node-runtime | 2 | 306 |
| registered storage | 3 | 255 |
| uncompared, owners.tsv sysroot:alloc | 1 | 94 |

Controls (`reach.py --controls`): with code edges alone, 0 of the 1,352 root windows are reached, so they hang off
descriptor tables only. The five most-referenced functions below the entries (10,069 to 43,205 referrers) are all
outside the set. 6,459 functions in the image have an unknown data referrer; 2 of them fall in the non-strict set
and are removed by the strict rule.

## Observations, inferences, unknowns

* Observation: every "Root ..." window is reached from `abci_hash` through descriptor tables, and no call or table
  path reaches any of them without passing `abci_hash`. The two largest non-root referrers are the root capture jobs
  `0x54423c0` (4,612 B, called by `0x4e34320` and `0x4e34ce0`) and `0x2b7f5b0` (4,668 B, called by `0x269a1b0`).
  The two copies follow the codegen unit of their caller, not the Aux type.
* Inference: the root visitor family is the traversal of the abci state root. This is caller- and data-backed owner
  evidence for the 1,352 windows, which the owner table had as `registered-claim` only.
* Inference: owners.tsv has `0x54423c0` as an abci lead (callers-first-party) but `0x2b7f5b0`, its codegen-unit twin, as
  an info-api lead because only the info-api inventory lists it. Both are reached only from the hashers, so the info-api
  lead for `0x2b7f5b0` is doubtful. Nothing is changed here.
* Not an owner proof by itself: "only through abci_hash" says where code is used, not which crate defines it.
  Generic library instances (rayon_core, core, alloc, the 285 foundation dependency windows) stay dependencies by the
  function item rule. The 266 uncompared functions (64,027 B) in the strict set are inventory leads for `abci`.
* `owner-leads.tsv`: 16 registered windows in the strict set whose component is neither `abci` nor a dependency.
  Most are auto-registered copies that inherited the component of the body they copy (for example `0x4e51aa0`, a
  storage copy of an abci drop). They are leads for review; no window is moved here.
* Unknown: indirect calls through pointers loaded from heap state or computed at run time are not modelled. A table
  that the census parser does not recognise is opaque; its slot functions count only through the strict rule.

This packet registers no window, changes no owner and no gate.

## Reproduce

```
git lfs pull
python3 -B research/work-items/RE-009-node115-abci-hash-reachability/reach.py --check
python3 -B research/work-items/RE-009-node115-abci-hash-reachability/reach.py --controls
python3 -B -m unittest tests.test_abci_hash_reachability_115
(cd research/work-items/RE-009-node115-abci-hash-reachability && sha256sum -c MANIFEST.sha256)
```
