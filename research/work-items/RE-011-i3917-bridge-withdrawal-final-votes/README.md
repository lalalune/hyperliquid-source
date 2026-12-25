# RE-011 · #3917 · Vote on a final withdrawal

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
One new bridge FDE, `0x368c5b0..0x368d379`. Addresses are ELF VAs. Static
comparison only. No captured executable ran. No gate change.

Owner (2026-12-24, l1-shared-lead): the window is registered as `l1-shared`, not `bridge`. The owner table proves
the function l1-shared by its own Location (`raw_signature_tracker.rs:231`), and the five sibling tracker-step
instances (`0x368acd0`, `0x368b9d0`, `0x368e2e0`, `0x368eeb0`, `0x368fa30`) are l1-shared windows. The bridge
vote types only instantiate it. Check: `RE-001-node115-function-owners/l1_shared_moves.py` (check_instances).

## Observations

The function records one vote. The key is a 20-byte address with a `u64`, the
voted value has 32 bytes and the voter is a 32-byte key. It is an instance of
the tracker step in
[signature trackers](../RE-011-i3917-bridge-signature-trackers/) and carries the
same panic location, `l1/src/raw_signature_tracker.rs:231:9`.

- A voter outside the current epoch's map is ignored. So is a vote for another
  value once the entry is decided.
- A voter with 2,200 undecided votes cannot open a new one.
- When a vote makes the quorum test `0x36872c0` true for the first time, the
  entry is marked decided, and both voter maps and the value are returned.
- If twice the number of entries exceeds 2,200, ten entries are collected and
  freed.

## Reconstruction

[probe.rs](probe.rs) equals the target in every byte outside 36 relocation
fields. These choices were needed. They are inferences from code generation:

- The result is formed in one expression: the first map cloned through a
  block, then the second map, then the value read back from the record. The
  signature trackers packet had this function with six bytes in another
  order. There the maps were bound to variables first.
- The build passes `-memssa-check-limit=40` to LLVM. **With the default of 100
  the body is 3,528 bytes and does not match.** The limit bounds how far LLVM
  looks back when it removes copies. The target keeps one 32-byte stack copy that
  the default removes. We did not find source that keeps it without the flag.
  So the node source may differ from ours around that copy.
- The other four instances stay in the build because they decide what is
  inlined. They are not claimed here. `a368d380` does not match its target.

## Reproduce

From the repository root with Python 3.12 and Rust 1.95.0 on Linux x86-64:

```sh
p=research/work-items/RE-011-i3917-bridge-withdrawal-final-votes
python3 -B "$p/verify.py"
cargo +1.95.0 test --release --offline --locked --manifest-path "$p/Cargo.toml" --target-dir work/final-votes
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[verify.py](verify.py) makes two clean builds and requires equal output. It
checks the type, addend, symbol and destination of each field, the GOT slots,
the `memcmp` import, the PLT stub of the unwind call and the library panic
location. The tracker's own location is pinned in the target only, because ours
names another file. It rejects every single-byte flip, each omitted or
redirected field and a truncated body. [Five tests](probe.rs) cover the layout,
the deciding vote, separate keys and values, unknown voters and epochs, and the
vote limit. [Results](offline.log).

## Limits

- Destinations are read from the target and checked, not predicted. The
  window is relocation qualified.
- The match depends on the LLVM option above. It is not claimed as a node flag.
- The callees have windows of their own. Only the calls to them are checked
  here. The quorum in the tests is a stand-in that needs four voters.
- All names are ours. Unwind records and the exception table were not compared.
