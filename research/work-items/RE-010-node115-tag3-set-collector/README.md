# RE-010 · BTreeSet<[u8; 20]> collector of the ChainExt tag-3 set (node #115)

Target: artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static comparison only; the node binary is never run.

## Result

One complete #115 .eh_frame FDE, 0x451de70..0x451e025 (**437 bytes**), equal to the rebuilt function outside its
relocation fields (raw equal 401/437; 9 four-byte fields; every field resolves to a registered #115 function,
GOT slot or the _Unwind_Resume PLT entry). It is the rustc 1.95.0 alloc instance
BTreeSet<[u8; 20]>::from_iter::<Chain<btree_set::IntoIter<[u8; 20]>, iter::Once<[u8; 20]>>> and is registered as
component foundation, dependency rust-alloc (library code, not first-party credit).

## Observations

- The only direct caller is 0x46e7fba inside the registered l1-shared ChainExt tag-3 set initializer 0x46e7ec0
  (RE-001-node115-l1shared-high-tag3). The owner table lists it as lead l1-shared (callers-first-party).
- The body collects into a Vec, sorts (insertion sort 0x436ebb0 for short input, driftsort through GOT 0x64e4e08)
  and bulk-builds the tree (0x3547170).

## Method

No new source. verify.py builds the probe of RE-001-node115-l1shared-high-tag3 unchanged (its README notes the
437-byte collector with an indirect sort call) with -Csave-temps and compares the instance from the post-ThinLTO
objects. MANIFEST.sha256 pins the probe files it builds.

## Reproduce

    python3 research/work-items/RE-010-node115-tag3-set-collector/verify.py
    cd research/work-items/RE-010-node115-tag3-set-collector && sha256sum -c MANIFEST.sha256
