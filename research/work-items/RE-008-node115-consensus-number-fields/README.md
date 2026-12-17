# RE-008 · Which decimal and hex writers do the JSON calls reach?

Component consensus, Linux x86-64 node #115, artifact
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The base is `043140db1f03cf49f10d462436a5f385ad28abb3` with the local
[signing references](../RE-008-node115-consensus-signing-bindings/README.md),
[helper inventory](../RE-008-node115-consensus-referenced-helpers/README.md)
and [writer comparisons](../RE-008-node115-consensus-writer-depth/README.md).
All addresses are ELF virtual addresses. All eleven comparisons count as
library dependencies. They do not add first-party consensus coverage.

## Evidence

Change types: non-ui

Test results: [Offline log](validation.txt) includes the two builds,
six tests of the comparison libraries, repository checks and the checkpoint
from the ongoing sequential repository suite. No captured executable ran.
No keys, chain activity or network access were involved.

Proof of change: [Decimal records](records.json) and [hex records](hex.json)
contain the incoming call instructions, source and target hashes, all
relocations, their resolved destinations, the comparison results and the
remaining direct FDE addresses. The raw source sections are indexed by
offset in [bodies.bin](bodies.bin) and [hex.bin](hex.bin). Identical sections
share storage. Each comparison spans a whole ELF STT_FUNC section and a
whole node .eh_frame FDE. No source or target body was trimmed.

Runtime logs: [validation.txt](validation.txt) records commands, compiler
and artifact identities, individual test outcomes and digest checks.

| Direct field | Target VAs | Calls in the original snapshot | Outgoing helper |
| --- | --- | ---: | --- |
| Pretty unsigned integer | 0x25b0f10, 0x5068480 | 4 | 0x2e06970, 0x54282a0 |
| Compact unsigned integer | 0x25b8c60, 0x50783d0 | 10 | 0x2e06970, 0x54282a0 |
| Compact 20 bytes | 0x259da10 | 1 | 0x26310e0 |
| Compact optional 32 bytes | 0x5090aa0 | 1 | 0x4e1c250 |

The pretty writers call the key serializer before emitting the two bytes
0x3a 0x20. The compact paths emit the separator and quotes, invoke the escaped
key writer and append 0x3a. The four decimal calls use the same complete
322-byte unlinked itoa implementation previously measured for both formatter
addresses. The resulting pointer and size feed the memcpy import at 0x64df508.
The GOT slot has dynamic relocation kind 6 and dynamic symbol index 7.

The two fixed-width fields pass 42 and 66 bytes of space, respectively, and
input lengths 20 and 32. A missing value on the latter path writes the four
literal bytes of null. The two hex callees and three more at 0x2630fd0,
0x3ee7590 and 0x4e1c140 share a 260-byte implementation. The latter three are
referenced from 0x2899ab0, 0x289a6c0, 0x3676c40 and 0x53655e0. Those four
callers remain unqualified. All five hex implementations use the prefix
0x30 0x78 on empty input. Otherwise the call through 0x64e4d08 resolves
to the registered to_hex_raw at 0x2eabb50 with leading-zero omission disabled.

The unreachable strings and 24-byte Location records are checked against
both source objects and target data. The path pointer at each site is a
relative relocation to 0x449ad3. The two source coordinates in serde_json
are ser.rs 641:42 for compact key failures and 664:42 for pretty value
failures. These observations identify encodings and layouts. They do not
establish the names of original Rust types.

## Reproduce

Run from the repository root with Python 3.14, Capstone 5.0.7, GNU ar, Rust
and Cargo 1.95.0 on x86_64-unknown-linux-gnu. The pinned Cargo resolution
needs the local crates.io cache for itoa 1.0.11. The hex replay reads the
cached impl-serde 0.4.0 archive, SHA-256
`ebc88fc67028ae3db0c853baa36269d398d5f45b6982f95549ff5def78c935cd`,
or accepts its path through --archive. Only the two licensed Rust source
files needed for that library are extracted to a temporary directory.
The [lockfile](Cargo.lock) pins itoa's archive digest. Builds are offline
and all build products go under work/.

```bash
G=research/work-items/RE-008-node115-consensus-number-fields
(cd "$G" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B "$G/replay.py"
python3 -B "$G/hex_replay.py"
rustfmt +1.95.0 --edition 2021 --check "$G"/*.rs
TMPDIR=/dev/shm python3 -m unittest tests.test_node115_consensus_crate_map \
  tests.test_node115_hotstuff_vote_and_qc tests.test_node115_staking_crate_map \
  tests.test_node115_staking_delegation tests.test_first_party_byte_census_115 \
  tests.test_node115_catalogue tests.test_collections_monomorph_census_115 \
  tests.test_hl_node_workspace_115
make verify catalogue-check
```

## Implementation and comparison

[The numeric writers](numbers.rs) separate key emission from borrowed value
emission. The one-call serialize_entry control produces the same JSON and
differs at ten non-relocation bytes of the pretty writer. The original
extent, unlinked control bytes and differences are retained in records.json.
With the default load optimization the compact candidate differed in twelve
non-relocation bytes around the state update and buffer load. The comparison
sets LLVM inlinehint-threshold to 400 and enable-load-pre to false. These
are local comparison flags. No product compiler profile was changed.

[The fixed-width fields](hex_fields.rs) use the licensed impl-serde macro.
The comparison uses the same LLVM options with 16 codegen units and
checks cross-unit references by the actual symbol in the generated rlib.
The numeric comparison uses one codegen unit. Both use PIE, checked
overflow and optimization level 3. [Numeric cases](cases.rs) and
[hex cases](hex_cases.rs) link the same rlibs used for comparison.
They cover decimal boundaries, maximum u64, escaped keys, buffer growth,
duplicate keys, all octets in both widths, zero, null and empty input.

The only masked bytes are the four bytes of actual PC32, PLT32 and
GOTPCREL object relocations with addend −4. The replay applies S + A − P
at the observed placement and compares every byte. Flipped opcodes fail
the unmasked comparison. Displacement mutations pass the mask and fail
the fixed-position check. Changing a Location path pointer fails the
separate data comparison. Two Cargo cache paths produced different
ThinLTO numeric suffixes on the local format_escaped_str_contents symbol.
[The replay](hex_replay.py) resolves the full symbol in each rlib and
checks the definition hash. For report comparison alone it ignores the
final .llvm decimal suffix on those twelve references. The original
symbol spelling remains in hex.json. No code or data bytes use that rule.

| Group | FDEs | Bytes | Raw equal | Non-RELA equal | RELA fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| Numeric fields | 4 | 1,474 | 1,338 | 1,322 | 38 |
| Fixed-width fields | 2 | 940 | 872 | 864 | 19 |
| Hex helpers | 5 | 1,300 | 1,175 | 1,160 | 35 |
| Total | 11 | 3,714 | 3,385 | 3,346 | 92 |

## Results and limitations

The six directly referenced fields add 2,414 bytes to the frozen snapshot.
This brings it from 238 to 244 of 300 FDEs, or 70,530 of 121,063 bytes.
The five nested hex helpers lie outside that count. The 56 remaining FDEs
include the four previous tree extent differences and three timeout queue
differences. Observed placements do not establish an independently linked
ELF, full transitive callees or runtime equivalence. No milestone gate is
requested. The next question is which tagged payload layouts and error
paths reproduce the four remaining callers of the three hex helpers.
