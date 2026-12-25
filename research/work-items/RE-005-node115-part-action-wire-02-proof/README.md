# RE-005 #3912 · part-action-wire-02 · UsdClassTransfer caller

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Boat's automatic update
failed on a missing owners.tsv.gz LFS object. The assigned crate had no diff
between base and origin/main `9ac75886929a419e71dd47372813818ed4f33d3d`.
Unrelated partial checkout changes are excluded.

## Observations

The original standalone crate has one lib.rs, std only, no Cargo dependencies.
Its four RE-015 vectors supply arbitrary labels. The caller resolves the labels
and memory offsets that those vectors leave open. Both serializer FDEs are
already in fp-action-wire.json. No new byte registration or gate is requested.

* At 0x2bcbbf5 the caller loads a qword, subtracts 0x86 and selects the
  difference for unsigned inputs at least 0x86. Table 0x6095dc slot 51
  (selector 0xb9) leads to 0x2bce326. Both adjacent entries go elsewhere.
* This arm advances RSI by eight and calls 0x240ad50 at 0x2bce38b.
  RDX points to four pointer/length pairs followed by serializer state.
  The callee reads offsets 0x20/28 only on the named path and 0x30/38
  on both paths. These bind to type and usdClassTransfer. Using the
  earlier UsdClassTransfer string instead changes all eight probe outputs.
* Relative to advanced RSI, loads at +8/+16 feed the string writer, four
  byte-swapped words at +48/+40/+32/+24 feed the hex helper, +56 feeds
  the unsigned writer, +64 feeds the bool writer and +65 feeds the
  chain switch. The switch's overlapping immediate stores recover Local,
  Sandbox, Testnet and Mainnet in selector order. offline.log includes
  raw instruction bytes, ELF VAs, actual pcrel FDE ranges and probe bytes.

## Interpretation and limits

record.rs maps these reads to a borrowed action for the existing encode_body.
The 74-byte minimum is the last read plus one, not a claim about enum size.
Selector 0xb9 is internal. No selector byte is added to the wire.
The adapter requires caller-resolved amount data, checks length and ignores
the pointer. It cannot verify the association. Rejection of malformed records
is an adapter policy. Native behavior on invalid Rust values is unknown.

The comparison uses static dispatch, strings and chain stores plus the existing
RE-015 field and MessagePack interpretation. It checks both modes, nonces
127 through 130 and both booleans. No captured execution, signing, whole
helper proof, compiler identity or normalization. The verifier rejects a
copy of slot 51 redirected to slot 50. Unit tests reject all 74 shorter
prefixes, wrong selectors, bad lengths and invalid bool/chain values.

## Evidence

Change types: non-ui
Test results: make doctor and make verify passed on the initial checkout.
Proof of change: the new adapter binds the action record to the wire names
and field values without requiring callers to invent tag strings.
Runtime logs: offline.log and tests.log, generated on Boat Linux AMD64
with Python 3.12.3, pyelftools, Capstone 5.0.7 and rustc 1.95.0.

Replay from repository root with the authenticated artifact installed.

```sh
p=research/work-items/RE-005-node115-part-action-wire-02-proof
s=src/node115-usd-class-transfer
mkdir -p work
cargo +1.95.0 fmt --manifest-path "$s/Cargo.toml" -- --check
cargo +1.95.0 test -j2 --locked --offline --manifest-path "$s/Cargo.toml" --target-dir work/aw02 -- --test-threads=1
python3 "$p/verify.py" > work/aw02.log
cmp "$p/offline.log" work/aw02.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
