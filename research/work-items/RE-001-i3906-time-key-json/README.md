# RE-001 / 3906: Time as a serde_json object key (0x269ee40)

Node 115 (SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`), component foundation.

| Node function | Bytes | Raw-equal | Outside relocations | Fields |
| --- | ---: | ---: | ---: | ---: |
| `0x269ee40..0x269f007` | 455 | 424 | 0 differences (423 bytes) | 8 |

### What it is (observed)

- Two callers, both first-party map visitors with `Time` keys read from JSON: `0x2789840` in the SmallMap visitor
  `0x2789770` (Time to Vec<DelayedAction>) and `0x27b8291` in the L1Map<Time, Vec<Withdrawal>> visitor `0x27b81c0`.
  Each first calls the out-of-line `has_next_key` (`0x1db9350`) and then this function. owners.tsv: lead
  component:foundation, rule callers-first-party.
- The body is serde_json MapKey::deserialize_any (eat_char with its overflow check, scratch.clear, StrRead::parse_str
  through the GOT), then chrono 0.4.38 `NaiveDateTime::from_str` inlined: `Parsed::new()`, `parse_internal`
  (`0x1620be0`) over the static 18-record `[Item]` table (`0x6405668..0x6405818`), `to_naive_datetime_with_offset(0)`
  (`0x1627e60`, GOT), and the error through `serde_json::Error::custom` (`0x2e321a0`).
- The overflow panic Location is serde_json `src/read.rs` line 570 column 9, which fits serde_json 1.0.151/1.0.152
  (1.0.154 has the same statement at line 597). The harness pins the vendored 1.0.152.

### Source

`harness/src/main.rs`: `pub struct Time(pub chrono::NaiveDateTime)` with `derive(Deserialize)`. The compiled symbol is
`<Time as Deserialize>::deserialize` for `MapKey<StrRead>`, with the newtype visitor, chrono NaiveDateTimeVisitor and
from_str all inlined. The map visitors `Rows` and `RowsS`, the extra readers and the MessagePack reader are build devices
that give this function the shape it has in the node; they are not claims about the node:

- two different key seeds (`next_key` and `next_key_seed` with a custom seed) give the Time reader two callers, so it is
  not folded into either;
- more JSON readers keep `has_next_key` out of line;
- the MessagePack `Time` reader makes the chrono `from_str` body available to the probe crate (without it the JSON path
  called an out-of-line `from_str`);
- the probe crate is built with 3 codegen units (dependencies 16), so the reader sits in another unit than its callers and
  returns its sret pointer in rax (`mov rax,rbx`), as the node does.

### Negative results (offline.log)

- Probe crate in 1 codegen unit: the reader is 452 bytes; it lacks `mov rax,rbx`. `census.py --build` refuses it.
- Earlier probes in this run, not logged byte for byte: serde_json 1.0.154 gave the same instructions with panic Location
  line 597 (census refused it); a single Time-keyed map inlined the reader into `next_key`; probe codegen units 4, 5, 6 and 8
  left `from_str` out of line.

### Checks

`census.py --recorded` rechecks `bodies.bin` against node 115 without a compiler: the extent is a complete FDE, all bytes
outside the 8 relocation fields are equal, every one of the 423 single-bit flips outside them is rejected, and each of the
8 differing fields is needed. The fields are checked by destination: calls and GOT slots land on complete node functions
(sizes in census.json), the two table references are the begin and end of a table with the same 18 chrono Item records and
texts, and the panic Location has the same line and column. `census.py --build DIR` repeats the comparison on a fresh
build from `build.sh DIR`.

### Reproduce

    bash build.sh $TMPDIR/tk
    python3 census.py --build $TMPDIR/tk
    python3 census.py --recorded
    python3 register.py
