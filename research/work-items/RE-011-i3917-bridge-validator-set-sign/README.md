# RE-011 · #3917 · Bridge2 validator set signature step

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x44d69f0..0x44d7210`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Observations

The step takes the owner, a one-byte flag, the expected signer, the action by
pointer and the validator history. The action holds a validator set (member
tree, epoch at +0x18) and a 72-byte signature at +0x20. In order the step:

1. looks up the validator of the expected signer for the epoch at history
   +0x58 (`0x36ca5b0`) and returns its error unchanged;
2. checks the ranges of the set (`0x364cc80`) and returns its error unchanged;
3. builds the tag 4 request from a copy of the set, passes it with the flag to
   `0x4526e40` and hashes the result with `0x46e1cb0`;
4. recovers the signer with `0x1536a90`. A hash or recovery error gives `0x7e`
   with the error word at +8. Another signer than the expected one gives
   `0x12e`;
5. asks the history for the set of the signed epoch (`0x36c7b30`), returns its
   error unchanged, and gives `0x37` when members or epoch differ;
6. adds the signature to the tracker at owner +0xf0 with the epoch as key
   (`0x368e2e0`), drops the returned decision and returns success (`0x1a2`).

The validator lookup comes first here. In the withdrawal step at `0x44d7210`
it comes after the signer check. A completed quorum and a first signature give
the caller the same result.

## Reconstruction

[probe.rs](probe.rs) is 1,957/2,080 bytes raw equal and 1,940/1,940 equal
outside its 35 relocation fields. These source shapes were needed. They are
inferences from code generation, and other shapes may give the same bytes:

- The range check, the comparison with the history and the copy of the set are
  ordinary functions in other codegen units. Inlined after import, the
  comparison keeps the lifetimes of its error copies, which then share stack
  slots, while the set from the history gets a slot of its own.
- Of the import limits tried, 50 to 75 match. At 40 and 45 the comparison
  stays out of line. At 80 and more the drop of the request loses its jump
  table. The packet uses 60.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-validator-set-sign
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/validator-set-sign
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots,
the PLT stub of the unwind call, the eight entries of the drop jump table at
`0x7cfbf0` and the file, line and column of the panic location at `0x646f278`.
It rejects every single-byte flip, each omitted or redirected field and a
truncated body. [Five tests](probe.rs) cover the layout, the order of the
calls, each error and sets with another epoch or other members, with stand-ins
for the external functions. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- Unwind records and the exception table are equal since the request is a temporary of its statement:
  [comparison](../RE-011-i3917-bridge-unwind-rest/).
- The callees have windows of their own. Only the calls to them are checked
  here. Their bodies in this build may differ from the node.
- All names are ours. The request variants other than tag 4 constrain only the
  inlined drop. The meaning of the flag was not examined here.
- `-import-instr-limit=60` stands in for the import decisions of the full
  program. It is not claimed as a node flag. The link leaves external symbols
  unresolved, and the linked library is not used.
- Unwind records and the exception table were not compared.
