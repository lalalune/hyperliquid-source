# RE-015 #3909 • Decoded chn map field

Global configuration (constants), Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 5846d1363efb641fab664d4fbbfcae4965744efe.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12
and Capstone 5 run

```sh
q=research/work-items/RE-015-chain-codec-115/json-chn-field
bash "$q/check.sh"
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

offline.log records source, lock and repeat optimized probe hashes, exact
tool versions, tests, linked ELF VAs and raw bytes. Checkout prefix removed.
Static disassembly covers caller FDEs [0x1f7e100,0x1f82681) and
[0x4112920,0x4116e5e), exporting selected blocks only, plus full field
visitors 0x2a6d7a0 and 0x3bd3ad0. Both compare length three and XOR
0x6863 and 0x6e, returning tag 5 at result+1. Signed entries at index
5 relative to 0x5d1c60 and 0x7c17c4 select 0x1f7e813 and 0x4113033.

The stack slots +24 and +32 start at 4. Occupied slots immediately
select the duplicate template at 0x43351a with three bytes from
0x5d3bf2 or 0x7c375c. Otherwise the whitespace loop commits +40.
EOF selects 3 and a wrong separator selects 6 through the peek helpers.
The colon commits before calls 0x1f7ef67 and 0x4113764 to 0x2674e40
and 0x467f590. Success stores the returned tag and loops. Error loads
the pointer at result+8 and leaves the map loop.

## Implementation and comparison

Previously callers had to locate the value and handle duplicates separately.
Independent MIT Rust read_chain_field in src/node115-chain-name-codec
accepts an already decoded key and feeds read_next_chain_value, preserving
cursor, depth and logical slot. Other keys decline dispatch. Duplicate
text precedes any outer position correction. Slot state on error is
logical only, as native cleanup can reuse stack space.

The replay extracts label, dispatch, mask, sentinel, separator and error
codes and interprets both chain visitors using prior reader contracts.
3,060 tuples matched across both sites, all separator bytes, EOF, all
slot states, near keys, all names, object limits and payload errors.
Six mutated fields rejected. 23 tests passed. No captured execution,
ABI, whole-map, compiled match, normalization, registration or gate claim.
Next trace missing chn after map end and the positional caller.
