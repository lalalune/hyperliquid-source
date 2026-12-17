# RE-012 #3921 clearinghouseState success body

Info API, node #115 Linux x86-64, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 0ed4729347550a715a472864105b462df4b9d5fc. Independent MIT Rust
src/node115-position-integer/clearinghouse_json.rs takes the previously
unserialized account_response::Response. No change to HTTP dispatch.

## Evidence

Change types: non-ui
Test results: 400/400 at each of rustc opt levels 0 and 3. All seven
corruptions differ. From repository root on Linux x86-64 run

    p=research/work-items/RE-012-position-integer-115/clearinghouse-json
    python3 "$p/check.py" | cmp - "$p/offline.log"
    rustfmt --edition 2021 --check src/node115-position-integer/clearinghouse_json.rs "$p/driver.rs"

Proof of change: see offline.log for the first raw input and compact JSON,
source/input/answer hashes, tool versions, readelf FDE and relocation
records and GNU objdump bytes. This extends ../clearinghouse-query on
successful results. Following index 7 in RE-001-node115-integration-20261217/
info-query-links/routes.tsv, ELF VA 0x2f0129e copies seven 16-byte
blocks from result+8 to the stack. The call at 0x2f012ed reaches
0x2efa180 which sets up a 128-byte buffer and invokes 0x2f13fb0.

The latter passes +24 and +56 to the summary writer through 0x2ec59e0.
0x2f13cb0 consumes four successive doubles per summary. The enclosing
writer next takes +88 and +96 via the same quoted amount field path.
0x2edf980 calls 0x44a61d0 through 0x64e5bd8. See RE-015-node115-delegator-summary-json
for precision proof and the reused independent Decimal oracle. The
vector at offset zero reaches 0x2ec8ab0 via 0x2f15e40. It iterates
length at +16 with 144-byte stride. 0x2ee20a0 writes type from the
relocated six-byte slice at 0x64612b0 and passes the unchanged element
to 0x2ec9e60 then 0x2f06b30. Time at +104 uses the unsigned writer
via 0x2ebf720. The oracle reads names directly from the pinned ELF.

Runtime logs: offline.log. Temporary direct rustc builds per
../group-writeback/check.py, no new Cargo graph. Synthetic fixtures only.
Finite extremes, ties and neighbors, rounded negative zero, unsigned
time limits, excess capacity, zero through three rows and early callback
failure tested. Probe objects stand in for the inner position only.
No native execution, private ABI, poll transfer, errors on the wire,
nonfinite behavior, allocation equivalence, byte placement or gate
claimed. Next implement 0x2f06b30 on actual grouped rows.
