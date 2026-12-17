# RE-005: six encoders of a signed deque in node #115, relocation-qualified (6 FDEs, 2,678 B)

- Target: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301` (parsed, never executed).
- Component: `serialization` (acceptance issue #3907, audit #3929). The identity gate stays false.
- Toolchain: rustc 1.95.0 (59807616e 2026-04-14), edition 2021, `-Copt-level=3 -Coverflow-checks=yes
  -Csymbol-mangling-version=v0 -Clto=thin -Ccodegen-units=16`. No `-Z` or comparison flags.

## Observations (offline.log)

Every function writes the deque length, then each 0x60-byte element: 20 bytes at +0 and a signature at +0x18.

| FDE | Bytes | Non-relocation bytes equal | Writer | 20 bytes | Loop device |
| --- | ---: | ---: | --- | --- | --- |
| `0x5827930`, `0x5827ae0` | 421 each | 405/405 each | size counter | inlined | `take_while` |
| `0x5827110`, `0x5827760` | 461 each | 449/449 each | vector | inlined | `take_while` |
| `0x24e84c0` | 457 | 445/445 | vector | call to `0x2787fd0` | `peekable` |
| `0x24e8690` | 457 | 445/445 | vector | call to `0x2787fd0` | `take_while` |

- The two functions of each pair in the first two rows are equal outside their relocation fields.
- `0x24e84c0` and `0x24e8690` pass a byte order argument (0) to the length varint `0x2935e30`; the others do not.
- The overflow panic location of the size-counting pair (`0x64b0ef0`) is `z_forks/bincode-fork/src/enc/write.rs:78:9`. The
  windows are therefore registered as vendored-crate code, without first-party credit.
- The bodies are committed unlinked. All 16 calls reach registered windows whose labels name the expected callee. The other 4
  relocations are the location and GOT slot operands of the overflow panic. None of the 20 relocations is placed, so no
  raw-equal claim is made.
- Negative controls: the plain loop and the other adaptor were built for every body shape. They have the target size but
  differ in 44 to 177 bytes. A corrupted body is rejected.

## Earlier work

`RE-008-node115-certificate-pair-deque-encoders` described `0x5827930`, `0x5827ae0`, `0x5827110` and `0x5827760` without a match and
placed the difference in the two-slice loop. This packet agrees with its call targets and row layout, and reproduces that loop.
That packet names the callers `0x5ab7ae0` and `0x5ab7ba0` and attributes the family to consensus. The encoded types remain
unidentified here.

## Build devices, not recovered source

- The loops go through `take_while(|_| true)` or `peekable()`. Both leave the visited elements and their order unchanged. They
  only change the order in which the compiler sets up the two slice cursors. `0x24e84c0` and `0x24e8690` have the same element
  type and callees but need different adaptors, so the adaptor is unlikely to be in the original source. What causes the
  cursor order in the original build is unknown.
- The vector writer stores the new length with `set_len(len + n)`. `Vec::extend_from_slice` gives 458 B in place of 461 B.

## Unknowns and limits

- Type and field names, and the error variant names, are placeholders.
- The signature, ordered varint and outlined array callees in the harness are stand-ins. Their target bodies are registered by
  other packets.
- The harness is an independent model of the bincode-fork encoder, not a build of the bincode crate.

## Reproduce

```sh
P=research/work-items/RE-005-node115-serialization-signed-deque-encoders
python3 -B $P/rebuild.py --check
python3 -B $P/rebuild.py --rebuild
python3 -B $P/rebuild.py --negatives
python3 -B -m unittest -v tests.test_serialization_signed_deque_encoders_115
```
