# RE-012 — home-node gate 0x4faca70: partial (122/139 instructions aligned, same size)

Component `node-runtime`, issue #3927. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Window `0x4faca70..0x4facd09` (665 bytes, one `.eh_frame` FDE, body SHA-256
`a4334b5c...`, as in RE-012-node115-node-src-location-fde-census). The captured
ELF is read as data only. Nothing was executed except our own rebuilt Rust.

**Status: partial. Not a byte match.** No window is registered and no gate changes.
The semantics of this gate were already described by
[RE-001-node115-home-node-disable-gates](../RE-001-node115-home-node-disable-gates/README.md),
which has no rebuilt code. This packet adds a clean-room Rust model.

## Result

[model/](model), built by [build.sh](build.sh) (rustc 1.95.0, ThinLTO), and
[verify.py](verify.py) (capstone; call/jump targets and RIP displacements
masked) give [records.json](records.json):

| | target | model |
| --- | ---: | ---: |
| bytes | 665 | 665 |
| instructions | 139 | 141 |
| aligned equal instructions | 122 | 122 |
| residual hunks | 9 | |

Four controls are rejected: three single-byte target mutations (the `None`
tag test, the resolver tag 0x1a2, the equality mask 0xffff) and one model
mutation.

The residual has two parts:

1. Setting up the validator-set iterator. The target branches on the root
   pointer: it loads `(height, length)` as one 16-byte vector for `Some`, and
   zeroes both for `None`. The model loads `height` unconditionally and
   selects the front-handle tag with `setne`.
2. Stack slots. The target puts the candidate copy at `rsp+0x20` and the
   iterator at `rsp+0x38`. The model puts the iterator at `rsp+0x18` and the
   candidate at `rsp+0x60`. The frame size (0xf8), the result slot at
   `rsp+0x80` and the `home` copy at `rsp` agree.

## Observations (target)

- Arguments: `rdi` = 4-byte key, `rsi` = tagged 20-byte identity (tag byte 1
  returns), `rdx` = state.
- The key is looked up inline in a B-tree at state+0x1c20/+0x1c28. Keys are
  4 bytes at node+8, the length is a u16 at +0x36 and the edges start at +0x38.
  Both keys are byte-swapped and compared unsigned. A hit panics with Location
  `0x649f978` (node/src/node.rs, 971:25).
- The second set (state+0x1c08 root, +0x1c10 height, +0x1c18 length) has
  20-byte keys (node length at +0xe6, edges at +0xe8). It is walked by direct
  calls to `0x5138730` (534 bytes, 62 call sites in the binary), at
  `0x4facba5` and `0x4facbeb`. Each key is copied, then passed with
  state+0x18f8 to the resolver through GOT slot `0x64e4f48`.
- The resolver result is 0x78 bytes. Word tag 0x1a2 carries 20 bytes at +2,
  which are compared with the identity. Any other tag is dropped through
  `0x4f32560` (a jump-table drop of a `u16`-tagged enum). A match panics with
  Location `0x649f990` (991:37).
- Both panics use the format template `\xc0\x18 Home node is disabled: \xc0\x00`
  (`0x432e72`). The first argument is a static `&str`
  `CONFIGURATION ERROR` (`0x91995c`, through slot `0x649f968`) displayed by
  `0x5616320` (`<&str as Display>::fmt`). The second is the key or the
  identity, displayed through GOT-loaded functions.

## Inferences (model choices that reproduce the 122 instructions)

- `state.disabled: BTreeSet<Ipv4Addr>` and `state.validators: BTreeSet<Address>`,
  where `Address` is `[u8; 20]` with derived equality. The resolver returns
  `Result<Address, Error>` from another crate, where `Error` is a
  `repr(u16)` enum of 418 variants (so `Ok` takes the niche 0x1a2) with size
  0x78 and a large drop.
- The loop is `validators.iter().copied().any(|v| matches!(resolve(..), Ok(u) if u == home))`.
  The `for` forms inline `next` and are about 1.1 KB (offline.log, experiments).
- Placement matters as much as source. `next` stays out of line only if its
  instance is in another codegen unit, with other callers. The model does this
  by putting the other users and a filler in the crate root and a filler in
  the gate module (small CGUs are merged otherwise). The `Error` drop stays
  out of line only if it has a second caller (`resolves_any`). These model
  the size of the real crate. They are not claims about its source.

## Unknowns

- The source of the iterator-setup and slot-order residual. The real type of
  the second set (`BTreeSet`, or `BTreeMap` keys) and of the identity enum are
  not fixed by this packet.
- The identity of the resolver `0x3c3f5a0` (slot target from the RE-001 packet) and of the error enum.

## Reproduce

```bash
p=research/work-items/RE-012-node115-home-node-gate
bash $p/build.sh work/gate-model
python3 -B $p/verify.py --model work/gate-model/hl --check
python3 -B $p/verify.py --check
bash $p/experiments.sh work/gate-exp
python3 -m pytest -q tests/test_node_runtime_home_node_gate_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```
