# RE-010 #3924: admission-key collectors and two request wrappers

Linux x86-64 node #115 only, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static comparison.

Sixteen complete FDEs, 5,463 bytes.

| Function | Addresses | Bytes each | Attribution |
|---|---|---:|---|
| `core::iter::try_process` | 0x2784740, 0x27848b0, 0x27852b0, 0x2785a10, 0x50f9480, 0x50f9e10, 0x50fa0d0, 0x50fa240, 0x50fa3b0, 0x50fae20, 0x50fb250, 0x50fb610 | 362 | `rust-core` |
| `BTreeMap<Key, ()>::insert` | 0x243d590 | 321 | `rust-alloc` |
| liquidator wrapper | 0x285e370 direct, 0x5349b70 timed | 267 | first-party |
| sub-account transfer wrapper | 0x23994a0 | 264 | first-party |

The first 13 (4,665 bytes) are standard-library generics compiled for the key type. They are
registered with a `dependency`, so they do not count as first-party bytes. The three wrappers
are 798 bytes.

## What the code shows

- `try_process` collects fallible keys into a B-tree set. On the first error it drops the
  partial set and returns the 112-byte error. The 16-bit value 0x1a2 stands for no error.
- `insert` orders keys by a tag and then by a value. Its five-entry jump table at 0x5ed0dc
  fits `Key` in [keys.rs](keys.rs).
- The liquidator wrapper clones a request (string, 8-byte value, flag) and passes it on.
- The sub-account transfer wrapper looks up the account class of the sender and of the sub
  account. Either one failing gives error 0x185. Class 4 passes if the state byte at +0x7b8 is
  set. Classes 0 to 2 pass, and any other class passes if the byte at +0x7b9 is not zero.

## What is compared

- Text: every function has the exact FDE extent. With each operand set to its stated address,
  all 5,463 bytes equal the node.
- Operands: 73. Direct callees must be FDE starts, GOT slots are checked by content, and
  `_Unwind_Resume` is resolved through its PLT stub. Each `try_process` copy calls its own
  `from_iter`. The direct group and the timed group each share one `dying_next` and one error drop.
- The five jump-table entries of `insert` equal the node.
- CIE and CFI equal the node, and so do the 12 exception tables of `try_process`.
- Builds: each router copy is compiled on its own and is compared only with its own build. In one
  build a function symbol may stand for one address only, so no callee difference is hidden.
  The collectors that share helpers differ in their iterator type. Their real row sizes are
  unknown, so the sources use a different size for each.

## Assumptions

- Names of keys, requests and fields are chosen here. They are not symbols from the node.
- One compiled body is compared at all 12 `try_process` addresses. The iterator types of the
  original copies are not established; they only show in the callee.
- Callee bodies are stand-ins that keep the call boundary. `from_iter`, `dying_next`, the error
  drop and `insert_entry` (0x26d5bb0) are not matched here.
- `Error` has stand-in owned variants, so that its drop stays a call as in the node.
- `text::copy` has its own module so that it is inlined by ThinLTO. Inlined earlier, the
  liquidator wrapper comes out at 270 bytes.

The component's `identity` gate stays open.

## Reproduce

Python 3 with Capstone 5, rustc 1.95.0 and cached dependencies.

```sh
p=research/work-items/RE-010-node115-selection-collectors
python3 -B "$p/verify.py"
python3 -B "$p/verify.py" --rebuild
python3 -B -m unittest tests.test_action_dispatch_selection_collectors_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has the output. The captured node was not executed.
