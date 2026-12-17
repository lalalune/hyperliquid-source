# RE-012 · #3921 · Load builder approvals from a #115 reader snapshot

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The two builder queries now have a common source of raw approval keys and
unsigned fee words. `InfoStateSnapshot::load_builder_approvals` takes a
stable reader, requested owners and an address-to-slice resolver.
It replaces both approval indices for exactly those owners after the
entire projection succeeds. A missing owner contributes no rows.

## Observed target paths

[verify.py](verify.py) repeats the [approvedBuilders trace](../approved-builders/)
and the [55-request dispatch proof](../info-query-links/) against the ELF.
[trace.txt](trace.txt) adds FDE bounds, hashes and instruction bytes.

* The first query's guard adds 0x1348 to the state pointer at reader
  +0xb00, then selects +0xb0. For `maxBuilderFee`, request 28 at
  `0x2976863` loads the owner from +8 and builder from +0x1c. The
  value construction at `0x273e298` through `0x273e2f2` identifies
  both fields. Guard `0x2a43d70` instead adds 0x13f8 in one step
  at `0x2a43efb` and `0x2a440b9`. Both readers reach the same table.
* `0x2eeae10` and `0x2b6e2b0` read the count at table +16 and
  records pointer at +8. They compare a singleton's address directly.
  Multiple entries use the inline index calculation at `0x2eeae6d`
  or `0x2b6e540` and lookup `0x26fe590`. Both use table words at
  +56 and +64, seven high tag bits, a mask at +32 and groups of
  16 control bytes at +24's pointer. Each candidate bucket loads
  an eight-byte index immediately before the controls in reverse
  order. Row stride is 256. The 16+4 bytes at row +232 are the owner.
  This permits reuse of the existing generic account-table probe with
  the two approval-specific layout parameters.
* Approval storage starts at row +128. For compact maps the remaining
  words are base, head and count. A logical step advances 32 bytes,
  with a second span on wrap. `0x2a4423a` and `0x2a4429d` add 24
  to the selected key address for its fee. Signed-minimum capacity
  instead selects root, height and count. The pair of addresses
  returned at `0x2f07d19` and `0x2f07d1d` are node +96+20*i
  and node +8+8*i. The two paths independently use child pointers
  from +320. Ascending traversal retains interior separators.
  The implementation checks parent and edge links on descent.
* Missing owner and missing builder both produce zero. A hit returns
  the fee word through `0x2a444f5`. Ready tag 31 at `0x29748f8`
  selects `0x2f01481`, loading the word at +8 into the second
  argument of `0x2f00030`. Its call at `0x2f00077` reaches the
  unsigned decimal writer `0x2ee1ee0` with 20 digits of scratch,
  pair table `0x642459` and single-digit OR 0x30. The normal
  return sets 200. Fee units need no conversion on this reader path.

## Offline validation

[Linux output](offline.log) records revision
`a022237e78499403d26c929f636cf2dfc52e291f` plus the three Rust files
in this change. The unmodified source archive was checked against Git
blobs for `src`, `research/components.json` and `rust-toolchain.toml`.
Cargo ran locked and offline on Linux x86-64 with Rust 1.95.0. All
46 crate tests passed in debug and release. Tests exercise each of
16 heads and counts 0 through 11, a 39-entry tree, and 16 damaged
images. Errors leave the previous indices unchanged.

The separate [comparison](probe.rs) loads 74 synthetic address mappings.
The Python fixture evaluates 106 decoded arithmetic operations for
owner placement using fixed table bytes 0 through 15. It fills records
from an independent ordered list, including eight wrapped layouts, a
second control group and a 71-key tree of height two. The expected
address arrays use the earlier target-derived writer model. The fee
expectations use the recovered decimal table and include 99/100,
9,999/10,000, 2^63 and u64::MAX. All 30 address responses and 236 fee
responses matched byte-for-byte through `InfoApiServer::handle_post`.
[Four single faults](controls.py) changed the owner offset, skipped the
wrap, read the compact fee at +16 or shifted the tree fee one slot.
All failed the comparison, and restoration passed.

The [earlier engine probe](../approved-builders/probe.rs) expected an
eleventh-key rejection on an older source tree. Its failure is retained.
Commit `0e130adc9` brought this boundary in line with the
[writer proof](../../RE-010-node115-builder-approval-source/).
[eleventh.py](eleventh.py) creates a temporary test variant. It checks
insertion at ten, rejected replacement and insertion at eleven, deletion,
and a successful replacement at ten. Both local handlers matched 26
valid requests. The current integrated handler returns 500 for five
invalid owners, and the standalone model returns 422. These local error
policies remain separate from native acceptance.

## Reproduce

Use the verified artifact, Python 3.12 and Capstone 5.0.7. Use cached
locked dependencies and the commit adding this packet. The existing
`info_state` test opens only an ephemeral loopback listener. The logged
commands ran in a network namespace with only loopback. All executed
Rust comes from independent reconstruction.

```bash
set -euo pipefail
p=$PWD/research/work-items/RE-001-node115-integration-20261217/builder-reader
out=$(mktemp -d)
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$out/sample.tsv" 2> "$out/trace.txt"
cmp "$out/trace.txt" "$p/trace.txt"
python3 -B "$p/../approved-builders/verify.py" > "$out/cases.tsv" 2> "$out/prior.txt"
python3 -B "$p/eleventh.py" > "$out/current.rs"
mkdir "$out/tree" "$out/current"
rev=$(git log -1 --diff-filter=A --format=%H -- "$p/verify.py")
git archive "$rev" -- src rust-toolchain.toml \
    research/work-items/RE-012-node115-vault-summaries-{response,cache-read}/records.json |
    tar -xf - -C "$out/tree"
cd "$out/tree"
export CARGO_TARGET_DIR="$out/target" CARGO_NET_OFFLINE=true RUSTUP_TOOLCHAIN=1.95.0
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=3 RUST_TEST_THREADS=2 CARGO_TERM_COLOR=never
export APPROVAL_CASES="$out/sample.tsv" INFO_QUERY_OUT="$out/current"
api=src/info-api/Cargo.toml
node=src/hl-node/Cargo.toml
rustfmt --edition 2021 --check src/info-api/{src/position,tests}/builder_approvals.rs "$p/probe.rs"
cargo metadata --manifest-path "$node" --format-version 1 --locked --offline > "$out/graph.json"
cargo test --manifest-path "$api" --locked --offline
cargo test --release --manifest-path "$api" --locked --offline
cargo clippy --release --manifest-path "$api" --locked --offline --test builder_approvals -- -D warnings
cp "$p/probe.rs" src/info-api/tests/approval_comparison.rs
cargo test --release --manifest-path "$api" --locked --offline --test approval_comparison \
    -- --exact decoded_reader_queries --nocapture
python3 -B "$p/controls.py"
dest=src/hl-node/tests/approval_probe
mkdir "$dest"
cp src/hl-node/src/http_server/*.rs "$dest/"
cat src/hl-node/src/http_server.rs "$out/current.rs" > "$dest/main.rs"
cp "$out/cases.tsv" "$INFO_QUERY_OUT/"
cargo test --release --manifest-path "$node" --locked --offline --test approval_probe \
    -- --exact approved_builders_probe --nocapture
sha256sum "$INFO_QUERY_OUT/approvals.tsv"
cargo test --release --manifest-path "$node" --locked --offline --test info_state
cargo rustc --release --manifest-path "$node" --bin hl-node --locked --offline \
    -- -Clink-arg=-Wl,-Map="$INFO_QUERY_OUT/hl-node.map"
```

The new loader needs an explicitly supplied, stable snapshot and covers
the in-process query model. The engine still uses its own registry and
its integrated `maxBuilderFee` response remains open. This does not
establish native behavior on damaged snapshots, concurrent reads,
mutation semantics, runtime acquisition, or full module equivalence.
The release link succeeded with existing warnings recorded in the log.
