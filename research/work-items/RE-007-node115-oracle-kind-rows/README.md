# RE-007 Oracle kind rows

Risk #3916, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Does Rust source reproduce 3db4e40, the function around the panic Location
`l1/src/clearinghouse/oracle/oracle_kind.rs:3:105`? Addresses are ELF
virtual addresses in hex.

| Function | Body | Bytes | Equal outside relocations | Called from |
| --- | --- | ---: | ---: | --- |
| 3db4e40 | `Vec::from_iter` | 685 | 617/617 | 3bcb6c0 |

The other 68 bytes are relocation fields, each checked against its target
destination in [records.json](records.json).

## Observations

* It collects one 56-byte row per remaining variant of a three-variant enum.
  The argument holds a reference to a word, a front index and a back index.
* Each row is tag 1 and the variant byte, the referenced word, then two unset
  16-byte options and three unset option bytes.
* The index arithmetic is what strum's `EnumIter` derive generates,
  including the size hint, read before the first allocation and at each
  growth.
* Every overflow check names the same derive attribute, at line 3, column
  105, through two copies of the Location. The compiled source splits its
  checks between two copies in the same way.

[RE-001](../RE-001-node115-oracle-kind-row-window/README.md) first decoded
the rows. [The value rows packet](../RE-007-node115-registration-value-rows/README.md)
shows the caller sorting them and dropping equal keys, comparing the tag,
the word and then the variant.

## Source

[kinds.rs](harness/src/kinds.rs) writes the iterator by hand, from the
decoded arithmetic, inside a macro. The macro gives all checks one source
location, as the derive does. With separate locations the compiler keeps one
more panic call, and the body is 13 bytes longer.

The rows are a 16-byte key and a 40-byte value in a tuple. One struct with
all the fields places the key after the options.

## Limits

* All names are inferred, including the variants'. The option payload types
  are assumptions, since only their tags are written. The key variant without
  a word is inferred from the comparison in 3d9b0c0.
* Unwind tables are not compared. The caller and the vector growth function
  are not claimed here.

## Reproduce

Needs rustc 1.95.0 and the crates in [Cargo.lock](harness/Cargo.lock), which
`cargo fetch --locked` provides. No target code is executed.

```sh
python3 research/work-items/RE-007-node115-oracle-kind-rows/verify.py
cargo +1.95.0 test --offline --locked --target-dir work/target/oracle-kinds \
  --manifest-path research/work-items/RE-007-node115-oracle-kind-rows/harness/Cargo.toml
```
