# RE-007 #3916 · Raw margin tier MessagePack encoding

Component `risk`, Linux x86-64 Node #115, file `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b21e889234`. Static ELF virtual addresses throughout.

## Evidence

- Change types: non-ui
- Proof of change: The [historical residual ledger](../RE-001-node115-fde-residual-ledger/residual.tsv)
  and [mapped inventory](../RE-007-node115-risk-mapped-inventory/inventory.tsv)
  both list the 316-byte FDE `[0x535fbc0,0x535fcfc)` as an open bracket.
  One new first-party comparison, 285/316 bytes raw equal, 280/280 equal
  outside nine verified disp32 fields. One relocation-qualified body,
  zero raw-equal bodies, zero unmatched bodies in this registration.
- Test results: Two clean builds agree. The verifier rejects 26 corruptions
  and alternate candidates. Three Rust tests cover the map keys, compact
  field order, unsigned widths, layout and zero leverage.
- Runtime logs: [offline.log](offline.log) includes the complete compiler and
  target bytes and [records.json](records.json) gives all differences and
  bindings. Only the Rust reconstruction was tested. No capture execution.

From repository root on Linux x86-64 with Python 3.12, pyelftools 0.33,
GNU c++filt and Rust 1.95.0, run

```sh
d=research/work-items/RE-007-i3916-risk-raw-tier-rmp
python3 "$d/verify.py"
cargo +1.95.0 test --offline --locked --manifest-path "$d/Cargo.toml"
sha256sum -c "$d/MANIFEST.sha256"
python3 tools/byte_window_overlaps.py
```

The packet-local crate uses the repository's vendored serde 1.0.229,
rmp 0.8.14 and rmp-serde 1.3.0. Each release build has an empty Cargo home
and target directory. ThinLTO, 16 codegen units, opt-level 3, overflow
checks on, v0 symbols and saved objects. The final crate uses LLVM
`-import-instr-limit=45` to keep newtype serialization out of line.
The default import setting in a scratch build inlined the newtype and
produced 277 bytes. These are reproduction settings, not recovered flags.
`--write` refreshes the comparison and unlinked compiler section.

## Observations

Three calls in `0x52fb340..0x52fb6e7` at `0x52fb42c`, `0x52fb469` and
`0x52fb56d` reach this FDE. Serializer byte +11 selects a map or array
of length two. The name writes occur only in map mode. The value loads
use a qword at +0 and a byte at +8 via the newtype. The latter's name is
eleven bytes, so it bypasses the ten-byte extension-name test in the helper.

| Object offset | Node #115 destination | Verified binding |
| --- | --- | --- |
| 48 | 0x57ce100 | map length, markers 80/de/df |
| 95 | 0x57ceba0 | array length, markers 90/dc/dd |
| 119 | 0x924dfe | lowerBound |
| 132, 189 | 0x57cf860 | write_str |
| 152 | 0x57d00b0 | write_uint |
| 176 | 0x924e08 | maxLeverage |
| 206 | 0x93a5d1 | MaxLeverage |
| 225 | 0x52f75b0 | serialize_newtype_struct |

All object fields are zero, with RELA addend −4. PLT32 calls require the
exact demangled source monomorphization and an exact target FDE start.
PC32 literals require identical object and target bytes. The owned Vec
serializer has the same extent but changes writer offsets and symbols.
Even pairing its references with the matching instruction bytes fails.

The already registered vendored dependency at `0x52f75b0` independently
agrees at 134/141 bytes raw and 133/133 outside the call to `0x57d00b0`
and the literal `expected tuple` at `0x91b2cb`. It receives no new credit.

## Inferences and limits

The names and field order identify the registration input described in
[margin-table registration](../RE-007-node115-margin-table-registration/README.md).
The nonzero constraint comes from that decoding evidence. The serializer
alone cannot distinguish NonZeroU8 from u8. Cell models the observed
load order. Neither the original Rust field declarations nor price units
are recovered here. The other four writer implementations differ in size
between the probe and target. Their call bindings are verified, their
internal code and unwind data remain outside the claim. The component
denominator remains open. Next compare the neighboring Content serializer
at `0x535fa30`, which uses the same keys and an explicit RawMarginTier name.
