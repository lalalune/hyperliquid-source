# RE-002 · EVM account view 0x434d930 and CoreWriter action 9 admission 0x38bee80

- Component evm. Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: the byte comparison is an observation. The names of the functions and types are inferred.
- Static analysis only. The captured binary is never executed. The one unit test runs independent Rust on synthetic bytes.

## Result

Both bodies are complete FDEs and equal the compiler output outside the compiler's own relocation fields. Every field is resolved.

| Function | Bytes | Raw equal | Fields |
|---|---:|---:|---:|
| `0x38bee80..0x38bf114` action 9 admission | 660 | 660 | 0 |
| `0x434d930..0x434da9b` account view | 363 | 347 | 4 |

2 functions, 1023 bytes.

## Action 9 admission

- The parser at 0x38bf120 calls it before it decodes the arguments of action 9. The rows of its action table are described in
  [RE-011-i3918-evm-action9-38d3490](../RE-011-i3918-evm-action9-38d3490/README.md), and an earlier partial candidate (655 of 660 bytes)
  in [RE-011-node115-head-check-38bee80-partial](../RE-011-node115-head-check-38bee80-partial/README.md).
- The payload must hold 96 bytes: a padded address, the offset word 64 and a length word below 256. The address and the low length
  byte are free. The function does not test that the string is present.
- The matching source ([action9.rs](harness/src/action9.rs)) takes the first 96 bytes by `get(..96)`, returns early for a bad offset
  word and for a bad address or offset value, and yields the test of the length word last. Six spellings of the two word helpers give
  the same 660 bytes. Testing the length by `len() < 96` instead gives 653 bytes, and other groupings of the last condition give 578 to
  672. No special compiler flag is used.

## Account view

- [lib.rs](harness/src/lib.rs) reads the account table at state+32 through the opaque lookup 0x3d48970, and returns the nonce, the
  balance and the code hash. *Observation*: a missing account and a failed read return zeros and no hash, and a hash equal to the two
  constants at 0x4537f0 and 0x452020 (the hash of empty code) returns no hash.
- *Inference*: the field names. *Unknown*: the names of the error variants. The model has two plain variants, one `anyhow` error and two
  byte buffers, which is what the drop code at 0x434d968..0x434da3b requires.

## Method and limits

- [build.sh](build.sh): rustc 1.95.0, edition 2024, opt-level 3, overflow checks, ThinLTO, 16 codegen units, two separate builds.
- [census.py](census.py) resolves each field from the target and fails for a target shifted by one byte and for a flipped bit.
- Unwind tables, callers and the callee 0x3d48970 are outside this packet. No gate change.

## Reproduce

```sh
p=research/work-items/RE-002-node115-evm-account-view-action9
make fde-index
bash $p/build.sh work/evm-view-action9
python3 -B $p/census.py --write work/evm-view-action9
rustc +1.95.0 --edition=2024 --test $p/harness/src/action9.rs -o work/action9-test && work/action9-test
```
