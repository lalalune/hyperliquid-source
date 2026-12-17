# RE-012 · Consensus message decode · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `8e920a4c8c`. All addresses are linked ELF VAs. Does the limited decode
wrapper of the [greeting](../RE-012-node115-transport-limited-decode/README.md)
also give 0x27005e0, which the consensus listener 0x2af8be0 calls?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) has both rebuild comparisons, four behavior tests and the corruption controls.
- Proof of change: 0x27005e0..0x2700cb6 had no registered window. [After placement](placed.hex) 1,750 of 1,750 bytes are equal with no mask. Before placement 1,498 are. The result destructor 0x26a97a0 matches in all 54 bytes outside its relocation fields.
- Runtime logs: [Static checks](offline.log) and [operands](records.json). No captured code executed.

### Observations

The decoder 0x2b6aea0 reads 20 bytes, then a u32 tag. Tags over 6 report the
name `Msg` and the range 0 to 6. It stores the 20 bytes last, at +0x178. The
value takes 400 bytes. An error is the niche 0x8000000000000007 in word 0.

| Tag | Payload bytes | Owned by the payload, from 0x26b0c40 |
| ---: | --- | --- |
| 0 | 8 | One Arc of a 40-byte allocation that holds a vector |
| 1 | 144 | Two maps, 96-byte and 104-byte rows (0x26afee0) |
| 2 | 304 + 72 | A vector of 32-byte rows, then an enum (0x26b1510) |
| 3 | 96 + 72 | Nothing |
| 4 | 152 + 72 | One map with 96-byte rows |
| 5 | 240 | Nothing for word 2, or two trees and two sets |
| 6 | 296 | Nothing |

The 72 bytes are a signature, read by 0x2cd7830. Tag 2 keeps its vector
capacity in word 0, and the other tags take the niches of that word.

### Reconstruction

The [wrapper source](src/main.rs) is the one that gives the other four
messages. [The message](src/consensus.rs) has the table above as Rust types.
All names except `Msg` are ours, and fields named `rest` have a known size
only. In tag 5 the order of the sets needs a nested struct. A flat one puts
them the other way round.

This driver uses 7 codegen units, the only count of the 16 tried that gives
the target's size. The target has every message in one binary, so the unit
split is a fitted setting, not a finding.

### Placement

* 54 operands come from the sibling wrapper 0x26fe940. [The table](rebuild.py)
  requires the same kind of instruction at each site. That wrapper was itself
  [placed](../RE-012-node115-transport-abci-decode/README.md) from this one.
  Each prediction reads only the other function's linked bytes.
* Scheduler check 0x24519c0: the one of 14 clones with no other caller.
* Decoder 0x2b6aea0: of two functions that load a string starting with `Msg`,
  the one with no call, jump, address load or pointer elsewhere.
* Result destructor 0x26a97a0: the one function with the compiled body. Its
  jump gives the value destructor 0x26b0c40.

### Limits

* The payloads are not decoded. After a valid tag the driver's decoder
  returns an error, so the tests cover the sender, the tag and the limits.
* The value destructor 0x26b0c40 (907 bytes) is not matched. The compiled one
  is 504 bytes and calls parts that the target inlines.
* Key and value types inside the trees are placeholders.
* Exception metadata is not covered. No component gate changes.

The test forbids reads inside the compared range during prediction. It
changes every operand, tries every other candidate and flips a bit in every
compiler byte of both bodies.

## Reproduce

Cached locked dependencies, Rust 1.95.0 (59807616e 2026-04-14), edition 2021
driver, opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-consensus-decode
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/consensus-decode-$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$P/Cargo.toml"
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
python3 -B -m unittest -v tests.test_transport_consensus_decode_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Next, match 0x26b0c40 and the payload readers of 0x2b6aea0.
