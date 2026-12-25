# RE-011 · #3917 · Address from text

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new FDE, `0x150d640..0x150d941`, registered under `foundation`. Addresses are
ELF VAs. Static comparison only. No captured executable ran. No gate change.

## Observations

The bridge contract registry (`0x155cd10`) reads its addresses with this function.
So do the command line, the transfer actions and several action readers. What it
accepts is known from the [transfer handlers](../RE-010-node115-transfer-handlers/)
and the [CID address reader](../RE-001-node115-cid-address-reader/), and its error
values from [this packet](../RE-010-i3924-action-dispatch-ownership-address-error-values/).
New here is the match.

## Reconstruction

[probe.rs](probe.rs) is 713/769 bytes raw equal and 713/713 equal outside its 14
relocation fields. The source shows these points:

- The digits go through `H160::from_str` of primitive-types 0.12.2. Its error
  becomes an anyhow error unchanged.
- The texts for a short input and for wrong leading characters pass through the
  [`LimitedDisplay`](../../../src/node115-base/src/limited_display.rs) adapter
  (`0x14ce760`), as in other base code. "invalid Address" does not.
- The leading characters are compared as characters, not as bytes.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64. The
published crates of `Cargo.lock` must be in the local cargo registry:

```sh
p=research/work-items/RE-011-i3917-address-text
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/address-text
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, both GOT slots and
the bytes of the five constants. It rejects every single-byte flip, each omitted
or redirected field and a truncated body. [Tests](probe.rs) cover the accepted
forms and each refusal in its order. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted.
- The callees have windows of their own. Only the calls to them are checked here.
- All names are ours. Unwind records were not compared.
