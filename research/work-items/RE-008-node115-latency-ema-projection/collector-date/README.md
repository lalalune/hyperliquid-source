# RE-001 #3906 Foundation utilities — date-only formatting callback

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base fdae4d7086f554b109cbdcac4062e11330638516. The
[adapter comparison](../collector-fmt/README.md) left the sibling
table's caller unknown. Does table choice determine date versus clock?

## Evidence

Change types: non-ui

Proof of change: [offline.log](offline.log) places the same existing
Wave 18 serde_json collect_str compiler section at three full ELF VA
FDEs. Each scores 265/316 raw and 316/316 after 14 recorded PC32,
GOTPCREL and PLT32 placements using S - P - 4. No masks. These are
conditional comparisons using observed bindings, including error,
allocator, panic and unwind edges. The census supplies relocation
positions and types, without proving original generic parameters.

| Start | Argument callback | Write table |
| --- | --- | --- |
| 0x4fcd720 | 0x57a6f10 date-time | 0x649ff88 |
| 0x4fcd860 | 0x57a6f10 date-time | 0x649ffd0 |
| 0x4fcd9a0 | 0x5616480 date | 0x649ff88 |

Table selection and argument selection vary independently in these
examples. The first and third share the table but differ at +83.
The [date-time callback](../collector-json/README.md) emits T and time
after its date. The third follows three pointers and tail jumps via
0x64e1158 directly to registered Chrono Debug at 0x1628bc0.

The independent Rust probe with three reference layers yielded two
loads and 12 bytes. Four layers produce three loads. Propose only
**0x5616480..0x561648f** as new dependency coverage, 12/15 raw and
15/15 after GOTPCREL +11. Existing node115-revm-w18-4fcd720 can
use the 14 placements in the log for review. No duplicate credit for
any caller. Reference nesting models indirection without identifying
the source types. No integrated link or gate claim.

## Reproduce

Test results: From repository root, Python 3.12.3, Capstone 5.0.7,
binutils 2.42 and rustc 1.95.0. build() records exact rustc -O inputs
for vendored num-traits 0.2.19 and chrono 0.4.38 directly. No Cargo
resolution. A separate locked node115-base build failed on a stale lock.

~~~sh
d=research/work-items/RE-008-node115-latency-ema-projection/collector-date
python3 -B "$d/check.py" | diff - "$d/offline.log"
rustfmt --edition 2021 --check "$d/probe.rs"
~~~

Runtime logs: [offline.log](offline.log) records two agreeing callback
builds, five synthetic year cases, 963 rejected input byte mutations
and 43 wrong destinations. Only authored tests run. Next verify the
combined foundation build and collector calendar output across years.
