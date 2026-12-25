# RE-011 · #3917 · Bridge2 withdrawal signature step

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x44d7210..0x44d7860`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

## Observations

The step takes the owner, a one-byte flag, the expected signer, the action and
the validator history. In order it:

1. rejects amounts of `0x0ccccccccccccccc` or more with `0x154`;
2. builds the tag 5 request (user, destination, amount, nonce) and passes it
   with the flag to `0x4526e40`, then hashes the result with `0x46e1cb0`;
3. recovers the signer with `0x1536a90`. A hash or recovery error gives `0x7e`
   with the error word at +8. Another signer than the expected one gives
   `0x12e`;
4. looks up the validator of the signer for the epoch at history +0x58
   (`0x36ca5b0`) and returns its error unchanged;
5. looks up (nonce, user) in the map at owner +0x98 and then (amount,
   destination) in the map at +0x28 of that row. A miss in either gives `0x94`;
6. adds the signature to the tracker at owner +0x80 (`0x368acd0`), drops the
   returned decision and returns success (`0x1a2`).

So a completed quorum and a first signature give the caller the same result.

## Reconstruction

[probe.rs](probe.rs) is 1,536/1,616 bytes raw equal and 1,520/1,520 equal
outside its 24 relocation fields. These source shapes were needed. They are
inferences from code generation, and other shapes may give the same bytes:

- `Map::contains` and the signer helper are ordinary functions in other
  codegen units. LLVM estimates the lookups as cold in the caller, and inlines
  the tree search only when it was first inlined into `contains`.
- The digest is passed by value to a small recovery helper. This decides which
  values share a stack slot.
- The terms accessor takes the key by reference, and the pending check takes
  key and terms by value.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-withdrawal-sign
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/withdrawal-sign
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots,
the PLT stub of the unwind call and the eight entries of the drop jump table at
`0x7cfc10`. It rejects every single-byte flip, each omitted or redirected
field and a truncated body. [Five tests](probe.rs) cover the layout, both map
forms, each error and the amount limit, with stand-ins for the external
functions. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- The callees have windows of their own. Only the calls to them are checked
  here. Their bodies in this build may differ from the node.
- All names are ours. The request variants other than tag 5 constrain only the
  inlined drop. The meaning of the flag was not examined here.
- `-import-instr-limit=40` stands in for the import decisions of the full
  program. It is not claimed as a node flag. The link leaves external symbols
  unresolved, and the linked library is not used.
- Unwind records and the exception table are equal since the request is a temporary of its statement:
  [comparison](../RE-011-i3917-bridge-unwind-rest/).
