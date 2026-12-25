# RE-005 #3912 · Six Action destructors, one source, separate codegen-unit partitions

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Question: the node has about twenty differently compiled drop glues of the trading Action enum
(`cmp`/`cmov` on discriminant 0x86, niche variant 0x14). What separates them, and which can be rebuilt?

## Result

| FDE extent | Bytes | Codegen units | Extra visible destructors | Raw equal | Fixed bytes |
|---|---:|---:|---|---:|---:|
| 0x189f8b0..0x18a0903 | 4,179 | 7 | P, R | 3,738 | 3,691/3,691 |
| 0x26aede0..0x26afe20 | 4,160 | 7 | P, D, R | 3,687 | 3,672/3,672 |
| 0x2df7e50..0x2df8eb3 | 4,195 | 7 | R | 3,721 | 3,707/3,707 |
| 0x4873c80..0x4874db6 | 4,406 | 8 | P, R | 3,941 | 3,898/3,898 |
| 0x4df4e50..0x4df5f73 | 4,387 | 8 | P, D, R | 3,924 | 3,879/3,879 |
| 0x59520e0..0x5953171 | 4,241 | 6 | R | 3,832 | 3,733/3,733 |

P is `CValidatorProfile`, D `Option<DecimalString>`, R `RegisterAssetRequest2`. All six builds use the same type
definitions, the ones of [RE-005-i3912-inline-action-drop](../RE-005-i3912-inline-action-drop/README.md). They always
keep the destructors of Action and VoteGlobalAction and the owned iterators of `BTreeMap<Address, ()>` and
`BTreeSet<Asset>` visible. Every byte outside a relocation field is equal, and so are CIE, CFI, the exception tables and
the three jump tables (90 outer, 17 HIP-3 and 11 spot entries).

0x1dad070 and 0x277eab0 have the same masked bodies as 0x189f8b0 and 0x26aede0. They are not registered here; the
exact and differing-callee copy registration decides about them.

## What selects a variant (observations on the rebuild)

- The unit count changes which container destructors share a unit with Action's drop glue. All three counts keep the same
  13 B-tree, 13 `VecDeque` and 5 `Vec` destructor calls. With 8 units one `UnvalidatedVec` destructor is also called from a
  cleanup path (9 resume sites, 256 exception-table bytes); with 7 that path is gone (8 sites, 232 bytes); with 6 it is back in
  another arrangement (9 sites, 240 bytes). That LLVM learns from the shared unit that the callee does not unwind is the likely cause,
  not something this comparison proves.
- A payload destructor that has a second user in the unit stays a call. P, D and R set that independently.
- A second user of an owned B-tree iterator puts the `dying_next` loop into Action's destructor. The two child-vault
  collections need one each.

The unit counts are those of this probe crate. They do not show the node's own crate split or its unit count.

## Limits

- Callees are recorded, not claimed. offline.log lists for each body those that differ from the callee of the same
  build: stand-in map value types (a 14 to 19 byte gap in two map destructors, other lengths for a few deque, tree and iterator
  bodies) and other compiled variants of the VoteGlobalAction and OutcomeDeployOperation destructors.
- The set of `Address` uses `BTreeMap<Address, ()>`, as in the earlier packet. `OutcomeDeployOperation` and
  the remaining type names are the ones of `src/node115-alt-trading-action-deserialize`; a destructor shows layout, not names.
- Not equal with any of the configurations tried (units 3 to 8, all subsets of P, D, R): 0x5b1d0f0 and 0x3d8e910 (the node inlines
  the ValidatorL1VoteAction destructor in both Action and VoteGlobalAction; LLVM puts it at cost 660 against 250 here), 0x2309b80 (the vector of price
  maps is inline), 0x2ab23d0, 0x2c97a00, 0x38f74f0, 0x51c1f00, 0x5632f20.
- Final placement and whole-ELF identity are open. No gate changes.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, from the repository root with fresh directories under work/.
Nothing is executed except the compiler; `true` stands in for the linker.

```sh
p=research/work-items/RE-005-node115-action-drop-partitions
bash research/work-items/RE-005-i3912-action-u8/build.sh work/act0 work/actdeps
for x in a b; do bash $p/run.sh work/adp$x- work/actdeps; python3 -B $p/check.py --build work/adp$x-; done
python3 -B $p/check.py | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Controls: a build with 8 units and none of P, D, R gives 4,391 bytes and matches none of the six; each body matches only its
own address among the six; changed bytes outside relocation fields, a short body and reversed jump tables are rejected.
