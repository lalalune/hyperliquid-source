# RE-005: nine B-tree map encoders of node #115, relocation-qualified (9 FDEs, 7,852 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=3`. No `-Z` or comparison flags.

## Observations (offline.log)

Every function writes the map length, then for each entry a 20-byte key and its value. The B-tree nodes hold 72-byte signatures
at +8 and keys at +0x320, or 12-byte packed times.

| FDE | Bytes | Non-relocation bytes equal | Writer | Key | Value |
| --- | ---: | ---: | --- | --- | --- |
| `0x51ffaa0` | 832 | 812/812 | vector | call | signature, one call |
| `0x5200b30` | 816 | 788/788 | vector | call | packed time |
| `0x5201840` | 800 | 772/772 | size counter | call | packed time |
| `0x5201150` | 927 | 895/895 | size counter | call | signature, limb calls |
| `0x51ff060` | 943 | 911/911 | size counter | call, address passed | signature, limb calls |
| `0x51ff410` | 886 | 858/858 | size counter by reference | inlined | signature, limb calls |
| `0x2455520` | 848 | 828/828 | vector, byte order argument | call | signature, one call |
| `0x2455870`, `0x2455c00` | 900 each | 872/872 each | size counter, byte order argument | inlined | signature, limb calls |

- The bodies are committed unlinked. All 29 calls reach registered windows whose labels name the expected callee. The other 32
  relocations are operands of 16 panic calls. For each, the GOT slot is the expected one, and the target's location decodes to
  `btree/navigate.rs:161:36`, `btree/navigate.rs:534:47` or `bincode-fork/src/enc/write.rs:78:9`. None of the 61 relocations is
  placed, so no raw-equal claim is made.
- The overflow locations name the bincode fork. The windows are registered as vendored-crate code, without first-party credit.

## What made the bodies equal

1. The map loop is a plain `for (k, v) in map` in a generic function of the library crate, instantiated by the program crate.
   The same loop written in the program crate gave 844 to 850 B in place of 832 B for `0x51ffaa0`.
2. Three codegen units. With 16 units all seven map and value forms tested have another size (negative controls).
3. The key encoder ends in `?; Ok(())`. Forwarding the result gives 801 B for `0x51ffaa0`.

`RE-008-node115-btree-encoder-unroll-layout` and `RE-008-node115-consensus-tree-writers` studied this loop layout. The latter left
`0x51ffaa0`, `0x5201150` and `0x51ff410` unequal.

## Build devices and limits

- `0x51ff060` and `0x5201150` differ only in whether the unused key address is computed. The harness gets this from the crate that
  instantiates the key's array encoder (`LocalKey`). This shows that the compiler could not see the callee, not where the
  original code was.
- The result depends on how rustc groups this small program into three units. It is not evidence of the original unit count.
- Type and field names, and the error variant names, are placeholders.
- The signature, packed time, limb and ordered varint callees are stand-ins. Their target bodies are registered by other packets.
- Not reproduced: the maps with a tagged 4-byte key at `0x5200490` (886 B) and `0x52014f0` (841 B).

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-tree-encoders
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_tree_encoders_115
```
