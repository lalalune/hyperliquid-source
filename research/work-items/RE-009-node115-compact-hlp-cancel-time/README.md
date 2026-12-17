# RE-009 / #3923 · Compact last_hlp_cancel_time to Exchange row 15

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ABCI source and evidence baseline `c3d6659cdce9b476be3652837e606af495080d1e`.
The [named clock comparison](../RE-009-node115-rmp-exchange-times/README.md)
starts from text. The [packed visitor](../RE-009-node115-root-packed12-captures/README.md)
leaves nonpositive years open. Here the materialized 0x42c8-byte image feeds
one additional leaf in node115-abci/src/abci_hash/compact_exchange.rs.

## Evidence

ELF VAs. The [writer](../RE-009-node115-checkpoint-to-root-slots/records.json)
uses +0x4288 at 0x5481007. Compact capture 0x4e34ec1 places that pointer
at stack +0x218, entry 30 from +0x128. With the capture intact,
[0x544254a..0x5442568](../RE-009-node115-root-packed12-captures/instructions.tsv)
loads entry 30 at +0xf0 into pair 15 (stack +0x100, pairs start +0x10)
with descriptor 0x64a8368. Relocations at 0x64a8380 and 0x64df5a0
link 0x3d5e950 to 0x141b1e0. The same TSV pins the callee instructions.

The signed shift at 0x141b202 extracts a 19-bit year. For year <= 0,
0x141b20f..0x141b234 adds whole 400-year cycles to year minus one and
compensates with -146097 days per cycle. The adjusted operand is nonnegative,
so the sign correction at 0x141b260 vanishes. check.py compares these
multiply/shift operations to Euclidean division over the full year domain.
The independent ordinal term (bits 4..12) adds 0..511 without signed overflow.
0x141b271 sign extends days before multiplying by 86400 and adding the
zero-extended word at +0x428c. Successful inline stores at 0x141b296 and
0x141b2ba supply LE i64 seconds then the unchanged +0x4290 dword to the
[existing BLAKE3 path](../RE-009-node115-abci-blake3-root/README.md).

## Reproduce from repository root

Run the Python block in the linked packed visitor README as printed for
the 101 instruction pins. Remaining commands follow.

```sh
p=research/work-items/RE-009-node115-compact-hlp-cancel-time
sha256sum artifacts/node/115/hl-node
uname -sm
python3 --version
rustc +1.95.0 -V
cargo +1.95.0 -V
objdump --version | head -1
python3 -B research/work-items/RE-009-node115-checkpoint-to-root-slots/verify.py
objdump -Mintel -d --start-address=0x4e34ec1 --stop-address=0x4e34ed0 artifacts/node/115/hl-node
python3 -B "$p/check.py"
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml --test compact_exchange_fragment
cargo +1.95.0 test --locked --offline --manifest-path src/node115-abci/Cargo.toml
```

[Offline output](offline.txt) includes index, input hex, epoch and preimage
hex. Trailing disassembly whitespace stripped. Fragment test excerpts start at the harness count on baseline, with
only tests/compact_exchange_fragment.rs updated, then with both changes.
Truncating division fails 198575 year terms. Flipping the low nibble and
next field leaves rows unchanged. Flipping a fraction bit changes row 15.
Rust tests use the component hash on expected bytes. Exhaustive coverage
applies only to the arithmetic models. Extreme words probe the visitor,
without claiming producer validity. No captured execution, live parity,
code comparison, fallback/error reconstruction or gate change. Next verify
the producer's packed date constraints.
