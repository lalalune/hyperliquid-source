# RE-010: Map::try_fold steps of the asset-key collectors

Component exchange (issue 3919), registered under action-dispatch with dependency rust-core.
Linux x86-64 node 115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301. Static comparison.

Fifteen complete FDEs, 6,663 bytes, all newly registered. They are standard-library code
(core::iter::adapters::map::Map::try_fold) instantiated for the node's key type, so they are
tagged rust-core and are not first-party credit.

| Copy | Addresses | Bytes each | Iterator |
|---|---|---:|---|
| direct | 0x294c090, 0x294c780, 0x294d440, 0x294e4c0 | 444 | slice rows of 80, 20, 16, 56 bytes |
| direct | 0x294c940 | 445 | [u32; 1]::into_iter() |
| timed | 0x543f2c0, 0x543f600, 0x543f990, 0x5440590, 0x5440750, 0x5440910, 0x5441060, 0x5441770 | 444 | slice rows of 20, 16, 56, 80 bytes |
| timed | 0x5441220, 0x54415b0 | 445 | [u32; 1]::into_iter() |

verify.py lists the row size, the asset offset and the resolver table offset for each start.

## Observations

- Each function takes the next row, reads a u32 asset from it and calls the function in GOT slot
  0x64e5b38. The dynamic relocation of that slot points to 0x46aac00. Its arguments are the asset,
  the context +0x7c0 (or +0x1330 in five timed copies) and the context +0x90.
- The callee returns a 112-byte result whose 16-bit tag 0x1a2 means Ok. On Ok the 16-byte value
  is returned. On an error, the residual slot is checked for 0x1a2 and, if it held an error, that
  one is dropped (0x29ec3c0 in the direct copies, 0x5630000 in the timed ones). Then the new error
  is stored and 7 is returned. An empty iterator returns 8.
- Callers: 0x294c780 is called twice by 0x22bf1a0, which is called by the try_process 0x2785a10
  registered by RE-010-node115-selection-collectors. That try_process collects into a BTreeSet of
  keys and returns the 112-byte error.

## Inferences

- 7 and 8 are the niche values of ControlFlow<ControlFlow<Key>> after a Key with tags 0 to 6.
  This is GenericShunt::next driving Map::try_fold, as collect::<Result<BTreeSet<Key>, Error>>()
  does. The Key and Market types are those of RE-010-node115-selection-collectors.
- The 445-byte copies read the asset from the iterator itself (alive range at +8/+0x10, data at
  +0x18), which fits a one-element array iterator.
- The error is a stand-in with 0x1a2 tags. With only a few owned variants, its drop glue is inlined
  into the drop of Option<Result<Infallible, Error>>, and that drop is called without the 0x1a2
  check. With 418 variants the drop stays a call and the check is inlined as in the node. The real variants are not known.
- All type, field and function names are chosen here.

## What is compared

- Every function has the exact FDE extent. With each operand placed at its stated address, all
  6,663 bytes equal the node.
- Operands: 3 per function. The resolver is a GOT slot checked by its dynamic relocation, the error
  drop must be an FDE start, and _Unwind_Resume goes through its PLT stub. Within one build a
  callee symbol stands for one address only.
- CIE, CFI and the exception table of each function equal the node.
- Each node copy is compared with its own instance: the direct and timed copies come from separate
  builds of the same source, and the unit test checks that no instance is used for two starts.

## Not compared

- The callers 0x22bf1a0 and its siblings (516 bytes, BTreeSet::from_iter with Vec::from_iter
  inlined). In the probes tried so far Vec::from_iter stays a call there, so they are left open.
- The resolver 0x46aac00 and the error drops are opaque callees here.

The component's identity gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies.

    p=research/work-items/RE-010-node115-asset-key-try-fold
    python3 -B "$p/verify.py"
    python3 -B "$p/verify.py" --rebuild
    python3 -B -m unittest tests.test_action_dispatch_asset_key_try_fold_115
    (cd "$p" && sha256sum -c MANIFEST.sha256)

offline.log has the output. The captured node was not executed.
