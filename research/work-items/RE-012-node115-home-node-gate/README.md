# RE-012 — home-node gate 0x4faca70 matches outside relocation fields (665 bytes)

Component `node-runtime`, issue #3927. Linux x86-64 node #115,
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Window `0x4faca70..0x4facd09` (665 bytes, one `.eh_frame` FDE, body SHA-256
`a4334b5c...`, as in RE-012-node115-node-src-location-fde-census). The captured
ELF is read as data only. Nothing was executed except our own rebuilt Rust.

**Status: relocation-qualified match of this one function.** The window
`node115-fp-i3927-node-home-node-gate-4faca70` is registered. No gate changes.
The semantics of this gate were described first by
[RE-001-node115-home-node-disable-gates](../RE-001-node115-home-node-disable-gates/README.md).
An earlier version of this packet was partial (122/139 instructions); the
change that closes it is described under Result.

## Result

[model/](model) is built by [build.sh](build.sh) (rustc 1.95.0, release,
ThinLTO, overflow checks, `-C save-temps`). [rebuild.py](rebuild.py) takes
`check_home_node` from the post-LTO object with its 16 relocations and
compares it with the target through `tools/byte_progress.compare`, the
registry comparator ([comparison.json](comparison.json)):

| | bytes |
| --- | ---: |
| window | 665 |
| relocation fields (16 relocations x 4 bytes) | 64 |
| non-relocation bytes | 601 |
| equal non-relocation bytes | 601 |
| raw equal bytes | 605 |

The fields are 6 PC32 data/function references, 4 PLT32 calls and 6 GOTPCREL
slots. rebuild.py resolves each field in the target and fails unless:

- the two B-tree `Iter::next` calls go to `0x5138730` and the `l1::Error`
  drop to `0x4f32560`;
- the GOT slots are `0x64e4f48` (resolver), `0x64df6b8` (`panic_fmt`, twice),
  `0x64e14e8` (`Ipv4Addr` Display) and `0x64ea6c8` (identity Display);
- `<&T as Display>::fmt` is `0x5616320`, the `CONFIGURATION ERROR` `&str` is
  `0x649f968`, the template is `0x432e72` and the two Locations are
  `0x649f978` (971:25) and `0x649f990` (991:37);
- one compiler symbol and addend give one address, and no two give the same one.

[verify.py](verify.py) gives the instruction view of the linked model
([records.json](records.json)): 139/139 instructions aligned, no residual hunk.
Its four controls are still rejected. Two separate build directories give the
same object function.

### What closed the residual

The earlier residual was the set-up of `state.validators.iter()`: the model
loaded the root height unconditionally and selected the front-handle tag
with `setne`, while the target branches on the root pointer and loads
`(height, length)` only when the root is present. The `None` arm of
`BTreeMap::iter` leaves height undefined, so LLVM may hoist the load only
when `state` is known dereferenceable. rustc gives `&T` the
`dereferenceable` attribute only when `T` is `Freeze`. Making `State`
contain an `UnsafeCell` (one `AtomicU64` word in place of a filler word, same
size and offsets) removes the hoist and also fixes the stack-slot order.
[experiments.sh](experiments.sh) records the control: variant `freeze` (the
old filler-only `State`) gives the earlier 122/139 with 9 hunks.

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

## Inferences

- `state` is not `Freeze`: the real node state holds interior mutability
  somewhere (a lock, atomic or cell). Which field it is, is not fixed.
- `state.disabled: BTreeSet<Ipv4Addr>` and `state.validators: BTreeSet<Address>`,
  where `Address` is `[u8; 20]` with derived equality. The resolver returns
  `Result<Address, Error>` from another crate, where `Error` is a
  `repr(u16)` enum of 418 variants (so `Ok` takes the niche 0x1a2) with size
  0x78 and a large drop.
- The loop is `validators.iter().copied().any(|v| matches!(resolve(..), Ok(u) if u == home))`;
  `any` with `let v = *v` gives the same bytes. The `for` forms inline `next`
  and are about 1.1 KB, and `any` over references gives 597 bytes
  ([offline.log](offline.log)).
- Placement matters as much as source. `next` stays out of line only if its
  instance is in another codegen unit, with other callers. The model does this
  by putting the other users and a filler in the crate root and a filler in
  the gate module (small CGUs are merged otherwise). The `Error` drop stays
  out of line only if it has a second caller (`resolves_any`). These model
  the size of the real crate. They are not claims about its source.

## Unknowns and limits

- The real types of `State`, the identity and the resolver error are
  stand-ins with the observed layout. The resolver `0x3c3f5a0`, the B-tree
  `next` `0x5138730` and the drop `0x4f32560` are not compared here.
- Unwind tables are not compared. The panic Location records and the template
  are bound by address and content, not rebuilt.

## Reproduce

```bash
p=research/work-items/RE-012-node115-home-node-gate
bash $p/build.sh work/gate-model
python3 -B $p/rebuild.py --build work/gate-model --check
python3 -B $p/verify.py --model work/gate-model/hl --check
python3 -B $p/rebuild.py --check
bash $p/experiments.sh work/gate-exp
python3 -m pytest -q tests/test_node_runtime_home_node_gate_115.py
(cd $p && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) has every command and output behind these numbers.
