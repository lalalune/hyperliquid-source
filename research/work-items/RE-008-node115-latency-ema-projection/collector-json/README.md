# RE-001 #3906 Foundation utilities — complete projected JSON tokens

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base e96c008f94cdd0ac6a06f6edb18fa133ad665931. Previously every writer
had to supply its own timestamp and finite number formatting. The default
json feature in src/node115-latency-ema-projection now renders both,
including through Rows::json_line. Explicit overrides and the standalone
rustc projection probes remain usable. Cargo.lock pins local paths by
repository revision. The checkpoint adapter is shared implementation,
without implying checkpoint handling here.

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) includes ELF VA ranges,
instruction bytes, FDE hashes and relative relocations. The collector
call at 0x50e8a35 supplies the borrowed clock to 0x4fcd860, which writes
quotes at 0x4fcd889 and 0x4fcd8ec around a format argument at 0x57a6f10.
The template at 0x43b857 is c0 00. The argument follows three pointers,
formats the date through 0x64e1158, emits T via vtable +32 and tail
transfers with clock +4 through 0x64e1160. Both targets are the same
as in [clock rendering](../../RE-009-node115-render-checkpoint-clock/README.md).
The vtable at 0x649ffd0 selects 0x50ed0f0, which passes one ASCII byte
for T to 0x50a3510. Date and time text contain no JSON escape characters.
The [matched numeric serializer](../collector-number/README.md) supplies
finite spelling via the existing MIT zmij 1.0.23 vendor tree. Direct
nonfinite rows still emit null. Projection sanitizes these to 0.0 first.

## Reproduce

Test results: From repository root with Rust 1.95.0, Python 3.12.3,
Capstone 5.0.7 and binutils 2.42

~~~sh
s=src/node115-latency-ema-projection
d=research/work-items/RE-008-node115-latency-ema-projection
for q in "$d"/collector-*/check.py; do
  python3 -B "$q" | diff - "${q%/*}/offline.log"
done
for flags in '' '--no-default-features'; do
  cargo test --offline --locked --manifest-path "$s/Cargo.toml" $flags -- --test-threads=1
done
cargo fmt --manifest-path "$s/Cargo.toml" -- --check
cargo clippy --offline --locked --manifest-path "$s/Cargo.toml" --all-targets -- -D warnings
python3 -B "$d/verify.py" --self-test
python3 -B tests/test_node115_latency_ema_projection.py
~~~

Runtime logs: [tests.log](tests.log) records 22 default and 20 minimal
tests. Six Python tests and the seven previous collector replays passed.
Sixteen frames at 0/1/64/65 rows match all 28,560 bytes. Expectations
combine target punctuation, hex digits, calendar inputs and separator
with explicit expected time and decimal strings. Eight wrong edges and
sixteen separator changes rejected. Invalid logical clocks return None
as a safe wrapper convention. No native invalid-state claim, captured
execution, full frame compiler match, new registration or gate claim.
Next compare the string adapter behind vtable +24 at 0x50b5fc0.
