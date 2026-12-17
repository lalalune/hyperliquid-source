# RE-007 #3916 · Token genesis balance writes

Component `risk`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `0950eb3690`. This extends the existing spot model after
admission, before the genesis supply check. The model previously required
constructing the maps directly. It now applies the two balance slices in
the order seen in the callers.

## Evidence

- Change types: non-ui
- Proof of change: `anchors.txt` pins the decoded checks, calls, stores
  and strides of both complete writer FDEs. `verify.py` rechecks their
  instruction boundaries, direct targets and indirect bindings, and
  rejects eleven mutations including changed stores and redirected calls.
- Runtime logs: `offline.log` records static parsing of the authenticated
  ELF, instruction bytes, negative controls and two clean locked Rust runs.
  No captured program was executed.
- Test results: 88 tests including three new integration cases pass on Linux x86-64 with Rust 1.95.0.
  They check empty slices, independent maps, repeated keys, zero and u64::MAX,
  and preservation of the blacklist and other tokens.

From the repository root with Python 3.12, Capstone 5.0.7 and pyelftools 0.33 run

```sh
d=research/work-items/RE-007-i3916-risk-genesis-writes
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
sha256sum -c "$d/MANIFEST.sha256"
```

## Observations

In the two upper-address callers starting at ELF VAs `0x55c8fe0` and
`0x55c9dd0`, the calls at offsets +0x110, +0x829 and +0x83d use GOT
slots 0x64e7d28, 0x64e7d38 and 0x64e7d40. The third caller is checked
only as an incoming reference. The first slot points at the known
validator 0x3bfa400. Its 93-byte message at 0x7bafa2 names both
user_and_wei and existing_token_and_wei, and it accesses the map at
+0x4f0. The remaining two slots select these writers.

| Writer | Input stride | Amount | Inner map | Flat and tree stores |
| --- | ---: | ---: | ---: | --- |
| 0x3bf9360..0x3bf958b | 32 | +24 | +0 | 0x3bf94fa, 0x3bf943d |
| 0x3bfbef0..0x3bfc0f5 | 16 | +8 | +32 | 0x3bfc066, 0x3bfbfbe |

Both check length before the outer entry lookup 0x3cccb60 at +0x4f0 and
default insertion 0x3f18ca0. A missing inner key takes the flat insertion
or vacant tree path. For an existing key the compare precedes an unconditional
64-bit store. Only changed values reach the shared state check at 0x64f01d8.
Both loops advance in input order. This supports replacing a repeated key
with the last supplied amount, including zero.

## Interpretation and limits

The first writer takes a key by address and the second takes a word.
The Address and usize key types follow the existing TokenGenesis model,
the input strides and the validator message. The method models successful
map effects using the existing BTreeMaps. It assumes admission has passed
and does not implement the enclosing handler, the blacklist update,
allocation behavior, out-of-bounds panic or the shared Once call via
0x64df9f0. Whether the latter produces a visible diagnostic remains open.
These are static observations and Rust model tests. Both writers remain
uncompared for byte identity. No new windows, helper credit or gate changes.
