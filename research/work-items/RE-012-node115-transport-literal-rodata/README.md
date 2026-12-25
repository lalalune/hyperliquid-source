# RE-012 node #115: transport .rodata literals compiled from net-utils

Issue #3911 (transport identity: data). Registers 20 `.rodata` literals (404 bytes) in
[fp-transport-literal.json](../../data-windows/fp-transport-literal.json). Each one is a complete,
relocation-free input section of our own rustc 1.95.0 objects whose bytes equal #115 at a unique placement.

## Method

[build.sh](build.sh) `OUT` compiles four of our builds with `-Csave-temps` (offline, locked):
the RPC frame packet (`--features connect`), the client write packet (`--features write,wframe,wconnect`),
the ip-semaphore constructor packet and `src/net-utils --all-features`.
[literals.py](literals.py) `OUT [--register]` then takes every `.rodata` target that a registered transport
function references (from [RE-012-node115-transport-data-references](../RE-012-node115-transport-data-references/README.md))
and keeps it only when:

1. an input section of a compiled object, placed by the in-section offset of a PC32 reference to it, equals the
   #115 bytes at the section alignment, and string sections start after a NUL;
2. the placement is unique and neither one-byte shift is equal;
3. every function of the whole binary that references a byte of the extent is a registered first-party
   transport window (otherwise the literal is listed under `not_transport_only` in [records.json](records.json));
4. its printable runs occur in the net-utils sources of the builds.

The payload [compiled.bin](compiled.bin) is the concatenation of the compiled bodies; [records.json](records.json)
names, for each literal, the builds and compiled symbols that use it.

## Results (from [offline.log](offline.log), run at fd27d668f3)

| | count |
| --- | ---: |
| `.rodata` targets of transport functions | 254 |
| no compiled section matches | 188 |
| ambiguous placement | 2 |
| placed | 53 |
| placed but shared with or referenced by non-transport code | 33 |
| **registered** | **20 (404 B)** |

All 20 rows load raw-equal with no relocation bytes. `overlaps.py` prints nothing and `regcheck.py` reports 0 problems.

Observations: the literal `bucket_limit_mult_threshold` occurs four times in #115 (`0x7e13ab`, `0x7e1a0c`,
`0x7e1c4f`, `0x920413`), each referenced only by its own transport functions, so the linker did not merge them.
`ip not v4` and `tcp_chunk` also occur twice each.

Limits: these are data windows; they change no function count. The 188 unmatched targets are mostly
pooled constants and literals of inlined dependencies; they were not examined one by one.
The data-references packet was rerun in the same commit to count the new windows (181 of 461 targets covered).

Test: `python3 tools/run_tests.py --only tests/test_transport_literal_rodata_115.py`.
