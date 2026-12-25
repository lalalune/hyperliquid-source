# RE-005 #3912 · The Action destructor with expanded map destructors, 0x51c1f00

Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Question: [RE-005-i3912-action-drop-units-2](../RE-005-i3912-action-drop-units-2/README.md) left 0x51c1f00 open. Its price-map destructor is
a call, while four `BTreeMap` destructors are expanded in place. What selects that?

## Result

| FDE extent | Type | Bytes | Units | Raw equal | Fixed bytes |
|---|---|---:|---:|---:|---:|
| 0x51c1f00..0x51c2f53 | Action | 4,179 | 6 | 3,770 | 3,735/3,735 |

Every byte outside a relocation field is equal, and so are CIE, CFI, exception table and the three jump tables (118, 11 and 28 rows). The type
definitions and layout stand-ins are those of the earlier packets, unchanged.

## What selects this variant (observations on the rebuild)

- With weight in `alloc::vec` and `alloc::collections::vec_deque` (`users.rs`) those two stay codegen units of their own, and the `btree::map` unit is
  merged with Action's. The target agrees: map functions the destructor uses lie close to it.
- In a merged unit a `BTreeMap` destructor with one caller is expanded. It stays a call where another function drops the same map type:
  here `BTreeMap<Address, BTreeSet<Asset>>` (`users::dispose`).
- Its iterator step `dying_next` would then be expanded too. It stays a call where another function consumes the same map by value (`users::rows`):
  `BTreeMap<Hash, Signature>` and three maps keyed by coin (margin table, margin mode, optional u64).
- The destructors of RegisterAssetRequest, RegisterAssetRequest2 and CValidatorProfile have another user, as in the earlier packets.

The build shows that such users are sufficient; which node functions they are is unknown. The weights and the unit count are build devices.

## Limits

- Callees are recorded, not claimed. offline.log lists the eight calls whose target differs from the callee of the same build: map destructors and iterator
  steps with stand-in key or value types (14 and 19 fixed bytes apart, or another length) and a `VecDeque` destructor (1,821 bytes against 632).
- A destructor shows layout, not names. The names come from `src/node115-alt-trading-action-deserialize`.
- 0x38f74f0 is a sibling (4,108 bytes) and still open. Without the user of `BTreeSet<Asset>`'s iterator this build is closest to it
  (mnemonic similarity 0.944); it is not part of this packet.
- Final placement and whole-ELF identity are open. No gate changes.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, pyelftools 0.33, from the repository root with fresh directories under work/.
Nothing is executed except the compiler; `true` stands in for the linker.

```sh
p=research/work-items/RE-005-i3912-action-drop-units-3
bash research/work-items/RE-005-i3912-action-u8/build.sh work/act0 work/actdeps
for x in a b; do bash $p/run.sh work/adm$x- work/actdeps; python3 -B $p/check.py --build work/adm$x-; done
python3 -B $p/check.py | cmp - $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Two builds in different directories gave the same comparison.json and bodies.bin. Controls: without the user of the signature map 4,799 bytes, without those of
the three coin maps 4,461. Changed bytes outside relocation fields, a short body and reversed jump tables are rejected.
