# RE-011 / #3918: evm function inventory from callers and data

- Component ID: evm
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation (reference graph, source paths); bounds only. Ownership of the open classes is unresolved.
- No gate changes. `total_function_windows` stays null. No byte-match credit and no registry change.

## Question

Which functions can be tied to evm by what they load and what refers to them, and how large is the set that is
reachable only through them? The identity gate needs a measured denominator. The
[mapped inventory](../RE-011-node115-evm-mapped-inventory/README.md) listed registered windows by label, so it could
not test labels or find unregistered members.

## Reproduce

```sh
python3 research/work-items/RE-011-i3918-evm-owned-inventory/inventory.py               # replays offline.log
python3 research/work-items/RE-011-i3918-evm-owned-inventory/inventory.py --registry    # adds the registry.log cross-check
python3 tools/run_tests.py --only tests/test_evm_i3918_owned_inventory_115.py
```

Python 3.12 and Capstone 5; about two minutes. The graph code is imported unchanged from
[RE-011-i3922-evm-rpc-owned-inventory](../RE-011-i3922-evm-rpc-owned-inventory/README.md): all 135,313 `.text`
FDEs decoded linearly, direct branches and RIP-relative operands as edges, GOT slots resolved through `.rela.dyn`,
writable data cut into objects at every referenced address.

## Roots

1. The 10 functions that load an `l1/src/evm/` panic Location (offline.log lists them).
2. The 314 functions that RE-001 classes `proved` with owner `component:evm` (rules own-type 229,
   registered-component 82, own-location 3). They are frozen in [roots.tsv](roots.tsv) so that the replay does not
   move when owners.tsv.gz is regenerated. `--freeze-roots` rebuilds it; it was built from owners.tsv.gz sha256
   `37cdb288399fb1639e04582777900bd48b0117839f037353795ad4e49df4a798`.

Together: 320 functions, 902,796 bytes.

## Result

4,529 functions (2,745,070 B) are reachable only through the roots, roots included. [inventory.tsv](inventory.tsv)
lists each one. Output: [offline.log](offline.log).

| Class | Functions | Bytes | Meaning |
| --- | ---: | ---: | --- |
| evm-source | 10 | 83,860 | Loads an `l1/src/evm` Location |
| proved-owner | 310 | 818,936 | RE-001 proved evm (the other 4 proved roots are in evm-source) |
| evm-referrers-only | 703 | 174,446 | Every referrer is a root and no other source tree is named: owner open |
| names-other-source | 521 | 794,352 | Names a vendored crate, a fork or another first-party tree |
| unattributed | 2,985 | 873,476 | No source path and a referrer outside the roots: owner open |

Control: the 10 Location roots alone dominate 1,098 functions.

Reachability is not ownership. Most of the dominated set is generic library code instantiated for evm types (the
registry files 3,563 of these functions under foundation with a dependency tag). So the counts bound the module and
do not size it: at least 320 functions (902,796 B) and at most 4,529 functions (2,745,070 B) of code that only evm
reaches.

### Owner observations (not acted on here)

- Six Location roots are not proved evm by RE-001: the block builders `0x29a6b90`, `0x2c71eb0`, `0x5486720`,
  `0x54897e0`, `0x5601e50`, `0x5605ee0` (81,870 B, all unregistered). RE-001 gives them leads by caller (abci for
  four, std for `0x2c71eb0`, evm for `0x29a6b90`). Each loads `l1/src/evm/hyper_evm.rs` Locations itself, which
  points at evm code (possibly inlined into its caller).
- [registry.log](registry.log) is a snapshot of the registry at the stated base and is not replayed. 11 proved roots
  are registered under other components, mostly serde or serde_json instances tagged `vendored-crates` (RE-001's
  own-type rule keeps derived code of an evm type with evm; the registry does not). 38 first-party windows of other
  components have only roots as referrers; most are generic L1Map or serde instances. 160 first-party evm windows
  (117,425 B) are outside the dominated set; most are derived serializers of evm types that other callers share.

## Limits

- Calls through vtables or function pointers built at run time are not edges. A function reached only that way is an
  entry, so it is outside the dominated set.
- The roots inherit RE-001's measured, not perfect, rule accuracy.
- Not a denominator: the evm identity gate still needs each open class resolved.
