# RE-015 / #3921 / Unwinding two Info API queries

Agent `bx_f8vypmgd_agent-4`, Slice B. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All locations are ELF virtual addresses. Which owned buffers do the
spot metadata and gossip auction query closures release on unwind?

## Observations

| Query | Inner vtable | Locked wrapper | Timed closure | Drop FDE | Bytes equal raw |
| --- | --- | --- | --- | --- | ---: |
| spotMeta | 0x6442860 | 0x29d9d70 | 0x2a49610 | 0x29ef790..0x29ef887 | 231/247 |
| gossipPriorityAuctionStatus | 0x6442940 | 0x29b26f0 | 0x2a57250 | 0x29e7c40..0x29e7c83 | 59/67 |

The verifier follows arms 4 and 51 from the [query map](../RE-015-node115-info-api-query-map/query-map.json)
at `714934af91`. It rechecks each outer poll's LEA, the +24 poll pointer,
the inner call, both wrapper transfers and the closure's exception table.
For spot metadata, pads at `0x2a49c4f` and `0x2a49c4d` reach calls at
`0x2a49c57` and `0x2a49c69`. For auction status the three calls are at
`0x2a57f3f`, `0x2a57f59` and `0x2a57f71`. The two leaf FDEs have no LSDA.

The first spot loop advances by 56 bytes and frees one nonempty buffer
per row. The second advances by 168 and tests three capacities at row
offsets 0, 24 and 48. The last two must be positive. Backing storage
is freed using capacity times stride. The auction drop returns immediately
for the signed-minimum first word. Otherwise it frees nonempty buffers
using multipliers 5 and 56, independently testing capacities at +0 and +24.

The only masks are four-byte GOTPCREL fields at +32, +97, +121 and +233
for spot, and +32 and +61 for auction. All six refer to `_rjem_sdallocx`
at slot `0x64df4a0`. No referenced literals, jump tables or placed bytes.
Both previously unregistered FDEs match outside those fields, with zero
raw-equal FDEs and no credit for callers.

## Inference and limits

[main.rs](main.rs) models two vectors of rows with owned strings for spot
and an optional pair of vectors for auction. Names, plain fields, actual
element types and the precise representation of absent strings are open.
Changing the market stride to 64 and first auction stride to 9 preserves
both code lengths and all relocation fields. Those controls fail at six
and one non-relocation positions respectively. A 16-unit trial gave a
275-byte spot drop. The query computations, allocator implementation,
complete denominator and Info API identity remain open.

## Evidence

- Change types: non-ui
- Test results: Linux x86-64, rustc 1.95.0, edition 2024, opt-level 3,
  one codegen unit, overflow checks and ThinLTO. The locked batch 10
  workspace from `c4d7375a18` supplies vendored tikv-jemallocator 0.6.0.
- Proof of change: [records.json](records.json) includes raw differences,
  source and caller hashes, landing pads, both negative builds and every
  destination. [bodies.bin](bodies.bin) contains the unlinked Rust sections.
- Runtime logs: [offline.log](offline.log) records the rebuild, twelve
  rejected mutations, both stride controls and three tests. Static only.

~~~sh
d=research/work-items/RE-015-i3921-info-api-query-reply-drops-115
python3 -u "$d/verify.py" --rebuild --self-test
python3 -m pytest -q tests/test_info_api_query_reply_drops_115.py
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~
