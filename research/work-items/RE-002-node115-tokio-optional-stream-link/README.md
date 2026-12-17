# RE-002 · Optional streams and socket cleanup

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The probe builds an object. No captured node or probe ran.

## Result

All 4,045 bytes of 35 complete FDEs match after placement.
The unlinked sections agree at 3,074 positions. Five upgrades
cover 757 bytes. Thirty new records cover 3,288. See the
[image](linked-code.bin), [trial report](linked-comparison.json)
and [offline log](offline.log). The independent [checker](verify.py)
rebuilds all 2,714 placements across 593 complete FDEs of these
lengths, including 2,679 rejected placements.

| Form | Bytes each | FDEs tried | Placements per FDE | Exact |
| --- | ---: | ---: | ---: | ---: |
| Socket | 80 | 207 | 6 | 19 |
| Traffic or compression | 148 | 211 | 2 | 12 |
| Stream | 184 | 85 | 6 | 3 |
| Option of Stream | 197 | 90 | 6 | 1 |

* The earlier [client](../RE-012-node115-tcp-client/) probe kept
  Stream and Option drop roots together. Its 10-byte candidate
  at 0x5b26b00 remains a length failure. The new
  [probe](option.rs) retains the option root alone. Eight codegen
  units yield a complete [197-byte section](unlinked-code.bin)
  and 16 fields. The first trial with the default object unit
  count emitted 591 bytes and failed the length check.
* Retain the same client ID and check the original 10-byte
  candidate at decoded offset 7,243. The other four upgrades
  reuse the exact archived unlinked sections. The new object
  uses independently built locked net-utils libraries from the
  [LZ4 timing probe](../RE-012-node115-lz4-timing/) with Tokio
  1.52.3 and tikv-jemallocator 0.6.0. The sections from the
  original client probe retain their own build provenance.

## Method and limits

* Try six previously exact PollEvented drops against each
  socket form. Resolve Registration by closest address among
  the 31 exact disjoint [runtime drops](../RE-002-node115-tokio-runtime-drops-link/).
  Select the nearest traffic and compression drops in their
  respective address lists for each stream. The independent
  check regenerates those lists with the two complete 148-byte
  placements before testing streams.
* Use 0x1616c70 and 0x47634e0 for the two distinct Arc slots.
  0x14744a0 supplies close and 0x5cef850 supplies unwind and
  cleanup abort. Repeated source references share placements.
  The verifier uses separate disjoint witnesses and checks
  every accepted instruction operand with Capstone.
* No final masks apply. Shifting each of 281 fields by eight
  changes 291 positions. Substituting 507 other placements
  changes 1,720. Single-bit failures cover all 4,045 positions.
  These are binary-selected layout hypotheses. Identical drop
  code can occur for other concrete types. The optional stream
  caller, generic types and full build graph remain separate
  from these code matches.

## Offline replay

Run from the repository root with cached locked crates, GNU
readelf, Rust 1.95.0, Python 3.14, pyelftools 0.33 and Capstone
5.0.7. Use the pinned pre-upgrade registry and compiler archive.

```sh
set -e
p=research/work-items/RE-002-node115-tokio-optional-stream-link
base=ff53c67b6ab5d5aa795b390ecdc403e94ff112d2
old=$(mktemp -d)
git show "$base:research/byte-windows.json" > "$old/windows.json"
git archive "$base" \
    research/work-items/RE-012-node115-tcp-client/records.json \
    research/work-items/RE-012-node115-tcp-client/rebuilt.hex | tar -x -C "$old"
for rep in a b; do
    w=$(mktemp -d)
    CARGO_TARGET_DIR="$w" RUSTFLAGS=-Csave-temps cargo +1.95.0 rustc \
      --release --offline --locked -j1 \
      --manifest-path research/work-items/RE-012-node115-lz4-timing/Cargo.toml
    bash "$p/build.sh" "$w/release/deps" "$w/option"
    python3 -B "$p/rebuild.py" --registry "$old/windows.json" --input-root "$old" --target-dir "$w/option"
done
python3 -B "$p/verify.py" --registry "$old/windows.json" --input-root "$old"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
