# RE-010 · Wrapped action caller at 0x2c69220

Issue #3924, action-dispatch. Static Linux x86-64 node #115 only.
`artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs.

## Can one Rust body reproduce the complete wrapped caller?

Yes, for the 1,395 bytes of FDE 0x2c69220..0x2c69793. The
[semantic packet](../RE-010-node115-router-callers/README.md) established
its paths and left caller byte identity open. [main.rs](main.rs) and
[types.rs](types.rs) compile to the same extent, instructions and stack
slots. This closes one of the three direct router callers. 0x27048a0 and
0x2c71250 remain unmatched.

## Observations

* The alias map at +0x3ca0 is read with a copied key. The override chain
  is not consulted.
* The argument block of 0x3becda0 is 0xb0 bytes: an optional-looking pair
  at +0, 64 bytes from exchange +0x3858 at +0x10, the action and exchange
  pointers at +0x50, the original key at +0x60, the selected key at +0x74,
  a flag at +0x88 and the 33-byte context at +0x89.
* Only error 0xd0 charges the usage map at +0x968. The weight is multiplied
  by four with saturation. The hash 0x2b6e540, lookup 0x26fe6d0 and
  or_default 0x26f6bd0 stay out of line.
* The addition to +8 selects the saturated sum, then selects again on the
  same carry. A single saturating_add emits one cmov instead of two.

## Inferred, not established

The type `Option<u64>` for the pair, the `bool` flag and a niche inside the
64-byte block are layout hypotheses. With them rustc picks every observed
offset without repr(C). Other types could do the same. Field and function
names are ours. The module boundaries in main.rs reproduce the inlining
and stack slots. The original source structure is unknown.

## Comparison

Two fresh rustc builds agree. Raw equality is 1,340/1,395 and all 1,339
bytes outside the 14 RELA fields are equal. Every field has width four and
addend -4. Placing the 13 calls, nine PLT32 and four through the GOT,
and the bounds location reproduces all 1,395 bytes. The
verifier also checks four relative GOT entries, the location
indexmap/src/map.rs:762:26, the CFI and all 52 LSDA bytes. No compiler
flag beyond the component's usual set is needed.

indexmap 2.10.0 follows the [release evidence](../RE-002-node115-indexmap-version-link/README.md).
Its panic line is 762 as in #115, where the 2.5.0 harness of earlier
handler packets gives 697. The usage key needs an inline equality for
0x26fe6d0 to stay out of line. The alias key keeps its external one.
Callees are unresolved declarations and earn no
credit. Identity of the component remains open.

## Evidence

Change types: non-ui

Proof of change: [Unlinked object text](rebuilt.hex) and [input hashes,
relocations, placement and raw differences](records.json).

Test results: Four tests in `tests/test_action_dispatch_wrapped_caller_115.py`
passed. They damage every target byte, each relocation attribute, the CFI,
the LSDA, the location and the extent.

Runtime logs: [Offline verification](offline.log). No captured binary was
executed. Reproduce from the repository root with Python 3.12, Capstone
5.0.7 and rustc 1.95.0.

~~~sh
p=research/work-items/RE-010-node115-wrapped-action-caller
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest -v tests.test_action_dispatch_wrapped_caller_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~
