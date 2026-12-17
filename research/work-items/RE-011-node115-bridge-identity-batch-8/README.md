# RE-011 · #3917 · Invalidation message array

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `63bf0d448`. Resolve the conversion called at 0x44e6c88 by
the [tag 7 encoder](../RE-001-i3917-bridge-abi-and-state-serialize/).

## Observations

The dispatcher at 0x4526230 calls 0x44e6c40 at 0x4526c36. The tag 7
encoder passes a vector at input offset 24 to 0x3da7c40. This routine
constructs an owning iterator with 32-byte stride. It compares the count
against 0x333333333333333 before reserving 40 bytes per output element.
Zero length takes the path at 0x3da7cbb with aligned pointer 8.
The call at 0x3da7cf4 passes the iterator and length guard to 0x3d3a240.
The result has tag 8 with a vector at +8. Unwinding drops the partial
vector via 0x3d93f40 or releases the original allocation by capacity.

The fold allocates 32 bytes per message at 0x3d3a298 and writes tag 1
at 0x3d3a2b5. Its unwind path publishes the initialized element count
at 0x3d3a33c. These observations support the [Rust model](probe.rs)
of an array of individually owned fixed byte strings. The ABI library
and enum labels are inferred. Neither captured nor probe code runs.

## Comparison

| Role | ELF VA | Length | Object equal | RELA fields | Placed equal |
| --- | --- | ---: | ---: | ---: | ---: |
| Message conversion | 0x3da7c40 | 283 | 251 | 8 | 283 |
| Iterator fold | 0x3d3a240 | 287 | 248 | 5 | 268 |
| Partial vector drop | 0x3d93f40 | 192 | 169 | 6 | 192 |
| Recursive token drop | 0x3d8fae0 | 401 | 373 | 7 | 401 |

The 16-unit probe outlined collection and emitted a 69-byte wrapper.
Two units reproduced all 251 bytes outside the eight genuine PLT32 and
GOTPCREL fields. [Verification](verify.py) places each field by compiler
symbol, unique allocator or error GOT slot and the identified fold,
drop and unwind entries. It also checks the recursive token switch
table using the [prior placement code](../RE-011-node115-bridge-identity-batch-4/).
All eight shifted addends, four instruction mutations and replacing the
allocation binding with release are rejected.

[Records](records.json) include full pre- and post-placement comparisons.
Only the 283-byte conversion is registered, as a shared library window.
The fold advances the input pointer before the copy in the probe and
after it in the target. Its 19 differences at offsets 96..109 and
112..116 inclusive are retained without masking. The two drop bodies
were already registered. No claim for surrounding functions, original
link order, exception tables or a complete denominator. No gate change.

## Offline replay

Python 3.12.3, GNU binutils 2.42, Rust 1.95.0 with opt-level 3, checked
overflow, ThinLTO, two codegen units and tikv-jemallocator 0.6.0.

```sh
p=research/work-items/RE-011-node115-bridge-identity-batch-8
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3da7c40 --stop-address=0x3da7d5b artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3d3a240 --stop-address=0x3d3a35f artifacts/node/115/hl-node
python3 "$p/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/bridge/Cargo.toml
make catalogue
make verify test catalogue-check
```
