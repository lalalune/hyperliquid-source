# RE-006 · Orderbook #3915 · Grouping field encoders

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Two [bracketed inventory entries](../RE-006-node115-orderbook-mapped-inventory/inventory.tsv)
now have direct field and variant evidence. Neither comparison earns window credit.

| OrderAction FDE | Call | Complete callee, end exclusive | Relative table |
| --- | --- | --- | --- |
| 0x59343e0 | 0x59344f5 | 0x50d8490..0x50d87f2 | 0x91a360 |
| 0x5934090 | 0x5934159 | 0x50d8800..0x50d88eb | 0x91a370 |

## Observations

Both callers take the field at +0x50. In named mode the first emits the
little-endian immediate for `grouping` and the other passes that literal at
0x459190. Each jump table has four signed offsets relative to the table
base. Reading in index order yields `na`, `normalTpsl`, `positionTpsl` and
the single-entry map with key `p`. The first body uses inline string stores.
The second calls 0x57cf860 for strings and passes `GroupingSerde`, variant
index 3, `p` and the payload to 0x53021f0. This agrees with the existing
[variant projection](../../../src/node115-alt-trading-action-serialize/src/types.rs).

Both payload paths load 32 bits at +4. The direct writer calls 0x57cfd20.
The second uses 0x57d00b0 through 0x53021f0. Sign tests on the low byte below
256, comparisons against 256 and 65536, and the cc/cd/ce markers with
byte swaps support a compact unsigned MessagePack payload. The harness tests
both sides of each width boundary, a multibyte pattern and the maximum u32.
It makes no claim about admissible business rates.

## Reproduction and limits

Run from the root with Rust 1.95.0 and the packages in Cargo.lock available offline.

```sh
d=research/work-items/RE-006-i3915-grouping-encoders
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

The verifier reads actual .eh_frame records and ELF sections, pins 12 calls,
checks both tables, and rejects 18 corruptions. It compares two clean offline
locked release builds using ThinLTO, 256 CGUs, overflow checks, save-temps
and PIE. The harness uses serde 1.0.229, rmp-serde 1.3.0 and rmp 0.8.14.
The projection of an owned Vec writer emits 885 bytes against 866. The
borrowed writer emits 868 against 235. Both mismatches and raw section hashes
are retained in offline.log. No placement, masks, RELA qualification or
new registry entries. The original specialization boundaries and exact
writer types remain open. No captured code was run. No denominator or gate
change follows from these two observations.
