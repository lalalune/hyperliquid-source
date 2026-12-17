# RE-009 · EVM archive block field and length handling

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

The [archive reader](../../../src/node115-db/archive-block/lib.rs) reconstructs
the MessagePack envelope shared by the [point and range paths](../RE-009-node115-block-table-keys/README.md).
Its type parameters isolate the [nested payload codecs](../RE-009-node115-archive-block-payloads/README.md).
The fourth parameter represents the whole precompile collection. The synthetic
probe uses Vec<u8> and the typed reader checks nested maps for duplicates.
The [probe](probe.rs) passes this decoder into both BlockTable operations,
using an offline EvmBlocks namespace and synthetic scalar payloads.

## Observations

The calls at 0x2698fc4 and 0x2698337 reach 0x26985d0. That function
sets the depth word to 32 at 0x2698605 and calls 0x1968f20. Success
copies 0x3e0 in-memory bytes, without testing for remaining input.
The failure arm writes tag 2. An input suffix after the first complete
value differs from an excess element inside a declared sequence.

The struct arity diagnostic at 0x641ef90 points at the 38 bytes
`struct EvmArchiveBlock with 5 elements`. At 0x1968f98 and 0x1968fa5 the
fixmap and fixarray cases take the low nibble. The table at 0x4eb014
selects the longer map and array forms with byte swaps. The container
arms decrement the depth and branch out if it reaches zero.

The map arm dispatches the identifier result at 0x1969714 using the
six entries at 0x4eb7bc. Two calls at 0x196a002 and 0x196a139 reach
the byte visitor. Its jump table indexes length minus five. The separate
string path at 0x196a04b also branches by length. The duplicate branches
load the same names independently.

| Tag | Identifier | Map arm | Sequence call | Omitted in map |
| --- | --- | --- | --- | --- |
| 0 | block | 0x1969724 | 0x19690f4 | Missing-field error |
| 1 | receipts | 0x19699dc | 0x196a54e | Missing-field error |
| 2 | system_txs | 0x19697f1 | 0x196ae60 | Empty collection |
| 3 | read_precompile_calls | 0x19698b2 | 0x196a5f8 | Empty collection |
| 4 | highest_precompile_address | 0x1969792 | 0x196b247 | None |
| 5 | Other | 0x1969aa7 | No position | Value consumed by 0x19ccaf0 |

0x196a4cc and 0x196a726 guard the required fields. For absent collections
0x196a980 and 0x196a9ad select empty representations. The address changes
from unvisited tag 2 to tag 0 at 0x196aa02. Explicit nil branches to
0x19695ec and writes 0. Checking duplicates before reading the value
also rejects a second nil.

For arrays, lengths zero and one reach 0x17fbb40 with their respective
counts. Lengths two and three can default collections, then reach the
same missing-fifth-position branch as length four at 0x196b236. The
call at 0x196b44b reports index 4. With the fifth position present,
0x22a5a26 checks for nil. Otherwise the call at 0x22a5a48 and map call
at 0x196a335 select 0x1b772a0. The length check at 0x196b3f1 rejects
remaining declared elements. The branch at 0x196b3f3 selects the
successful copy for zero remaining.

The first field reaches 0x17b82e0. The single-entry variant path checks
a length of one and calls 0x18c10c0. Its byte visitor at 0x22dc350
compares length seven and the characters of Reth115. Its string visitor
at 0x22dc420 references the same seven-byte variant via 0x642d0b8.
The public sync checkout's types.rs provided a naming cross-check only.
The envelope is independently written from the target evidence.

## Complete comparisons

[Records](records.json) retain raw target bytes, hashes, relocations,
the jump table and all three comparison outcomes. [Object bytes](rebuilt.hex)
are concatenated in record order. The `windows` list contains only
new claims. Prior registrations and negative comparisons stay in `records`.

* The complete field visitor at 0x1843ad0 agrees in 676 of 680 bytes
  before masking. Its only relocation is PC32 at offset 15 with addend
  −4. It targets 0x4ac208. For all 22 signed entries the compiler's
  section-relative destination minus the entry offset equals the node
  destination minus the function start. The byte comparisons recover
  all five names. This adds 680 first-party bytes.
* The string variant visitor matches 51 of 59 bytes raw. PC32 and PLT32
  bind the variant list and unknown-variant error helper at 0x17fbba0.
  The [existing registration](../RE-001-node115-first-party-serde-wave2-census/README.md)
  retains ownership of that function.
* The rebuilt variant byte visitor is 200 bytes against 203. It
  receives no credit. Neither the enclosing 12,255-byte deserializer
  nor the full reader, database or node is claimed equivalent.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, Linux x86-64, Capstone 5.0.7, release ThinLTO
with overflow checks. Cargo selected locked rmp-serde 1.3.0, rmp 0.8.14
and Serde 1.0.228. The local index rejected a new 1.0.229 resolution as
yanked. Compiler-version and library-version identity remain unproven.

Proof of change: Four debug and release [tests](../../../src/node115-db/archive-block/tests/envelope.rs)
cover short and overlong arrays, suffixes, all truncations, reordered
maps, duplicate and missing fields, unknown subtrees, depth exhaustion,
array16/32 and map16/32, nil and variant spelling. A rejected row at
height 256 consumes no accepted-row budget between 255 and 257 in
either direction. The verifier decodes ten whole FDEs, rejects 135
mutations to instructions, dispatch data and names, and separately
rejects entry corruption in each matching body.

Runtime logs: [Offline tests and comparisons](validation.txt). The
captured binary was only read statically. No real chain fixtures were
used. This does not prove the codecs for sealed blocks, receipts,
transactions, precompile calls or addresses, the dynamic reader prefix,
historical snapshot compatibility or the complete storage milestone.

From the repository root with dependencies cached, run

```sh
set -e
a=research/work-items/RE-009-node115-archive-block-reader
bash "$a/check.sh"
(cd "$a" && sha256sum -c MANIFEST.sha256)
```

check.sh compares the regenerated records.json with legacy symbol hashes
(`17h<16 hex>E`) and `.llvm.<N>` suffixes normalized. The probe's first-party
crates are path dependencies outside this packet's workspace, so Cargo derives
those hashes from the absolute checkout path and they differ between clones.
Every other field and rebuilt.hex must match exactly; `--write` leaves the
files unchanged when only those hashes differ.

### Subsequent validation

[Archive admission](../RE-009-node115-archive-admission/README.md) adds the
post-decode block checks and traces both precompile maps to the sorted
ring and tree builders. This fixture still exercises wire decoding alone.
The compiler symbols changed after adding those types. The comparison
bytes, relocations and target operands reproduced unchanged.
