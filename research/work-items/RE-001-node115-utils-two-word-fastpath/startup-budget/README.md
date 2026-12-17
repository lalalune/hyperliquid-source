# RE-001 #3929 — startup message ownership and truncation

Node-runtime / foundation, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base abcde81632be83f517ccc31dd24b42a89ec982f7. MIT analysis.

## Reproduce

Change types: non-ui

Test results: Linux x86-64 Python 3.12.3, Capstone 5.0.7, binutils
2.42, rustc 1.95.0 --edition=2021 -O --emit=obj,link, no Cargo.
From repository root

~~~sh
q=research/work-items/RE-001-node115-utils-two-word-fastpath/startup-budget
python3 -B "$q/check.py" >work/budget.log && cmp work/budget.log "$q/offline.log"
(cd "$q" && sha256sum -c MANIFEST.sha256)
~~~

Runtime logs: [offline.log](offline.log) includes full FDE identities,
decoded slices, placement JSON, raw template offsets in the standalone
object, fixture lengths, suffixes and hashes. Only synthetic Rust ran.

## Evidence

Proof of change: startup-label located the second argument. Now track
all four straight-line setups from that call through _print. ELF VAs
use text minus 4096 and rodata identity. In 0x2ae41e0 the argument
array begins at rsp+80, in 0x2cde430 at rsp+768. Offsets +8,+24,+40
hold the timestamp, label and message formatters. The +32 pointer
selects nested arguments at rsp+48 or rsp+32. Only that third
argument passes through 0x2600610. Both panic sites separately
reuse the original inner template and value/formatter pair.

The message wrapper points to writer table 0x6433888 whose +24
slot resolves to 0x14cd3b0. This writer subtracts each part's byte
length, backs up over UTF-8 continuations on underflow and sets
remaining to zero. On successful formatting the wrapper emits
0x5f2605 for five bytes whenever remaining is zero, including an
exact fit. WARN leaves 10000 bytes. ERROR leaves 9970 after the
prefix used by NodeError::Cli. Timestamp, program label and final
two line feeds are outside the budget. RE-012 can use
node115_base::limited_display::LimitedDisplay around the nested
message only in the src/hl-node/src/main.rs error and help routes.
The panic payload has no such truncation here.

## Implementation and comparison

Re-link the previous RE-009-node115-abci-evm-filter-identity paired.bin
compiler body with all five PC-relative fields using S+A-P. The
100/120 raw comparison becomes 120/120 with zero masks. Each shifted
slot fails. Verify the 73-byte writer directly and place the single
label formatter GOT reference to Formatter::pad. Existing windows
only. Route names build on diagnostic-exits and startup-label.

The new probe imports src/node115-base/src/limited_display.rs.
Two identical objects contain the target format sequences. The
two-byte placeholder can also occur as a suffix. Its identity relies
on the target references. Decode target templates independently and
compare 48 whole strings per build across one to four byte characters
at offsets -4 through +1 from each budget. Prefix and marker come
from the ELF. Synthetic stamp and label isolate the byte limit.

## Results and limitations

No new window or gate. Standalone wrapper/writer extents 116/77
differ from 120/73. The placed comparison uses the existing compiler
artifact. No whole caller or runtime output claim. Next check whether
the same writer is used on successful command diagnostics.
