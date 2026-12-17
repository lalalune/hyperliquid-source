# RE-001 #3929 · Info API request ownership and maxMarketOrderNtls

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `d449a7bfb9ef97b0fa94157b99dcfc77c3869234`. All addresses
below are linked ELF virtual addresses. Only independent Rust probes ran.
The captured artifact was read as data.

## Gate decision

**Keep full Info API acceptance open.** The
[December 13 review](../../RE-001-node115-progress-review-2026-12-13/)
and [December 17 review](../../RE-001-node115-progress-review-2026-12-17/)
distinguish buildability from complete implementation. The earlier
[component review](../../RE-001-node115-progress-review-2026-12-11/review.json)
identified an unlocked position library and missing handlers. All four
registered paths now build from their own locks with Rust 1.95.0. The
[observed Linux build](offline.log) resolved 325 local packages for hl-node.
The root directly depends on info-api, node115-info-request-value and
node115-position-integer. The fourth path, node115-risk-candidate-scan,
is an info-api dependency. Only info-api had named archive rows in the
release link map among these four. Inlining and dead-code elimination
limit what an absent symbol establishes.

Both handlers returned 200 for 55 synthetic type probes at baseline.
[Response keys](before.tsv) show 39 instances of a shared fallback in
hl-node and 38 in the separate InfoApiServer. Their respective fallback
key sets include only `type, chain, height, abciStateRoot, evmKvCount`
and `type, chain, height`. After implementing one response, these counts
fall to 38 and 37. The model emitted empty `assetPositions` even with
a synthetic `totalNtlPos` of `7.0`. The integrated implementation also
hardcodes that list as empty. Request routing, real snapshot reads,
position records and serialization still need full-scope reconstruction
and differential review. No gate, byte-window or coverage change is requested.

## Target observations

[verify.py](verify.py) authenticates the ELF, joins the unwind index to
actual FDE records and decodes each inspected extent in full. The
[static transcript](verified.txt) gives the combined frame digest and
selected exact bounds. The 295 FDEs include shared helpers. Their byte
sum is the inspection scope only.

* [routes.tsv](routes.tsv) derives each spelling from the reachable
  `type` call in the [logical value constructor](../../RE-005-info-request-value-115/)
  at `0x273bf30`. The independent string descriptor at
  `0x643a9e0 + 16*i` must agree. Both value construction and the outer
  poll compute index zero for nonnegative first words, otherwise
  `word + 2^63 + 1` modulo 2^64. The 55-entry relative tables are
  `0x5f45d0` and `0x600060`. This establishes a static valid-index
  relationship. Malformed wire inputs and private Rust enum ABI remain open.
* The HTTP caller loads vtable `0x6441e80` at `0x2e401f7`, calls slot
  +24 at `0x2e4021a`, and checks 58 for pending and 57 for error.
  Its ready conversion at `0x2e404cb` uses GOT `0x64e8930` to
  `0x2f00c30`. The outer poll is `0x29738e0..0x2977559`.
  It has 48 boxed arms, five inline polls and two direct results.
  All 53 pending state IDs in 3 through 55 return via the resume table
  at `0x5fff80` to the same poll site as the initial arm.
* `vt_or_direct` holds the first vtable or a direct entry. For an
  adapter, `next_vt` and `next_poll` record the next hop. The wrapper
  using line 127 allocates the size in `inner_vt`. Its slot +24 resolves
  through `.rela.dyn` to the poll with source locations at lines 82 and
  81 of `info_server/src/abci_state_info_handler.rs`. The two transfers
  from the lock scope agree on the guard. Each of 55 distinct guards
  checks bit 3 and the unsigned limit -16, attempts a +16 atomic
  compare-exchange on the word at +0x6a8 and has atomic -16 releases.
  This is static control-flow evidence, without lock scheduling claims.
* Two arms have two possible subqueries, `vaultSummaries` and
  `settledOutcome`. They account for the 57 rows. The spot and perp
  deployment auction status requests share a reader and a response
  builder. `outcomeMeta` reaches a guard directly. `maxMarketOrderNtls`
  constructs a constant result. The 55 variants reach 53 distinct
  first body builders via table `0x642598`. For `userFees` the first
  qword passes through, 2 denotes pending and either low ready value
  0 or 1 selects slot 21. Other successful tags select slot `tag - 2`.
  `error57` indicates structural reachability of the common error store.
  The analysis follows both conditional edges, treating calls as returning.
  It does not assert that every edge is feasible for every payload.

The [#3921 comparison](../../RE-012-i3921-info-api-reference-placements/)
left 210 relocation fields unresolved. The trace associates 54 inner
vtable fields and 54 next-call fields with specific requests by offset
and relocation kind. Of the 55 lock scopes, 42 intersect the
[qualified foundation wrappers](../../RE-001-node115-lock-scope-references/)
at both transfer fields. Twelve intersect rejected wrappers, retaining
their original unmasked differences at offsets 31 and 32. One is outside
that comparison. These are observed target operands. All masks remain
in force because this method reads the very displacements being identified.

### Position linkage

For `clearinghouseState`, index 7 selects `0x2976166`. Vtable
`0x6443490` leads to `0x2981e20`. The nested vtable `0x6442d60`
leads to `0x29787e0` and call `0x297885c` reaches `0x29cddc0`.
Both application transfers lead to `0x2a46df0`. The two sites
`0x2a46fa1` and `0x2a47368` call `0x297bb50`, whose `0x297bbf5`
calls `0x2b91f90`. At `0x2b9227a` this joins the
[position batch](../../RE-012-position-integer-115/response-batch/)
at `0x2370ff0`, including the two cursor calls to `0x238ddb0`
and position calls to `0x2c7fd80`. Its optional call `0x2c80135`
uses GOT `0x64e7f28` to candidate scan `0x2f063f0`. This identifies
the caller chain. It leaves the exact account inputs and final response
vector open.

### Reconstructed constant response

Index 13 selects `0x29763cf`. The call at `0x29763d4` resolves through
GOT `0x64e6d80` to `0x2f16100..0x2f16162`. Its iterator supplies
three 16-byte records at `0x644428..0x644458` and one trailing pair
from stack offsets +0x20 and +0x28. The collector at `0x2ee6460`
loads the byte key and unsigned word at +8, converts by splitting into
32-bit halves using the bias constants at `0x451210` and `0x450170`,
and divides by the binary64 value 1,000,000 at `0x4599a0`. All four
inputs fit exactly in binary64 and divide to exact integers.

The ready store at `0x29763ef` sets tag 16. Conversion slot 14 goes to
`0x2f00e49` and calls `0x2ef6820`. It writes HTTP 200 on success.
Writer `0x2eb1920` emits nested arrays and unquoted byte keys. The
amount calls at `0x2eb1a3d` and `0x2eb1bd7` use `0x2edf980` and
the [shared decimal formatter](../../RE-015-node115-delegator-summary-json/)
at `0x44a61d0`. Its trailing-zero loop preserves one fractional digit.
The static expectation is exact for this constant input.

```json
[[25,"30000000.0"],[20,"5000000.0"],[10,"2000000.0"],[1,"500000.0"]]
```

Both reconstructed handlers use the same new response function. The
integrated handler answers before reading the engine. Its Linux release
call at `0x7e701` resolves through `0x14b9a8` to `0xc05f0`, verified
by the selected nm, objdump and readelf lines in [offline.log](offline.log).
Those three addresses belong only to this rebuilt ELF. The synthetic
probe compared the unmodified handler source in an isolated test against
the candidate, with all 54 other response bodies unchanged on both sides.
The tests use type probes with synthetic user and builder fields. They
do not establish complete native validation of each variant's arguments.

## Controls and limits

All 55 shifted label assignments and 53 shifted resume assignments failed.
Substituting a size-compatible `openOrders` poll for the clearinghouse
poll selects the wrong reader. The Rust test rejected separately swapped
rows, an incorrect divisor and removed quotes. Restoring the candidate
passed. The raw comparison preserves the earlier missing fixture errors
and the intervening stale lock at `c2990f4fa`. The measured baseline
already includes its upstream repair. A vendored C build retried after
a compiler diagnostic. Rust formatting checks found existing differences
in handler.rs, handler_and_variants.rs and http_server.rs. The added
and removed lines of rustfmt's suggested edits were unchanged before
and after this patch.

The [later compatibility check](compatibility.log) captured a renewed
lock failure on two subsequent revisions. On an isolated copy of
`6c03d5d73`, Cargo added only the missing dependency from
node115-peer-queue to node115-owned-frame-send. With this separate
correction all 55 synthetic response pairs matched the earlier candidate.
The primary result uses the committed, unmodified lock at `d449a7bfb`.

## Reproduction

From the repository root, use Python 3.12.3 with Capstone 5.0.7,
Linux x86-64 and the materialized node #115 artifact. The first
comparison needs no build. Keep all generated outputs under ignored work.

```bash
set -euo pipefail
p="$PWD/research/work-items/RE-001-node115-integration-20261217/info-query-links"
w=$(mktemp -d "$PWD/work/info-query.XXXXXXXX")
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$w/routes" 2> "$w/verified"
cmp "$p/routes.tsv" "$w/routes"
cmp "$p/verified.txt" "$w/verified"
```

Set `CHANGE` to the commit introducing the four source edits. If reviewing
the unapplied source patch, set `PATCH` to its absolute path instead.
The test crate uses a copy of the private handler with the probe appended
so it can exercise the exact function without opening a socket.

```bash
base=d449a7bfb9ef97b0fa94157b99dcfc77c3869234
if [ -z "${PATCH:-}" ]; then
    PATCH="$w/market.patch"
    git diff "$CHANGE^" "$CHANGE" -- src/info-api/src/response.rs \
      src/info-api/src/handler.rs src/info-api/tests/handler_and_variants.rs \
      src/hl-node/src/http_server.rs > "$PATCH"
fi
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS=3 RUST_TEST_THREADS=2
for step in before after; do
    root="$w/$step"
    mkdir -p "$root"
    git archive "$base" -- src rust-toolchain.toml \
      research/work-items/RE-012-node115-vault-summaries-response/records.json \
      research/work-items/RE-005-info-request-value-115/frozen-cases.tsv \
      research/work-items/RE-012-position-integer-115/{client_fixture.rs,target-smoke.tsv} \
      | tar -xf - -C "$root"
    if [ "$step" = after ]; then
        git apply --directory="${root#"$PWD"/}" --whitespace=error-all "$PATCH"
    fi
    (
        cd "$root"
        export CARGO_HOME="$root/home" CARGO_TARGET_DIR="$root/target" INFO_QUERY_OUT="$root"
        for name in info-api node115-position-integer node115-risk-candidate-scan node115-info-request-value; do
            cargo build --release --offline --locked --manifest-path src/"$name"/Cargo.toml
            cargo test --release --offline --locked --manifest-path src/"$name"/Cargo.toml
        done
        manifest=src/hl-node/Cargo.toml
        cargo metadata --offline --locked --manifest-path "$manifest" --format-version 1 > metadata.json
        cargo rustc --release --offline --locked --manifest-path "$manifest" --bin hl-node \
          -- -Clink-arg=-Wl,-Map="$root/hl-node.map"
        cargo test --release --offline --locked --manifest-path "$manifest" --test wired_node115_modules
        testdir=src/hl-node/tests/info_query_link
        mkdir "$testdir"
        cp src/hl-node/src/http_server/*.rs "$testdir/"
        cat src/hl-node/src/http_server.rs "$p/probe.rs" > "$testdir/main.rs"
        cargo test --release --offline --locked --manifest-path "$manifest" \
          --test info_query_link -- --exact query_link_probe --nocapture
    )
done
python3 -B "$p/verify.py" "$w/before" "$w/after" > "$w/checked" 2> "$w/recheck"
cmp "$p/routes.tsv" "$w/checked"
cmp "$p/verified.txt" "$w/recheck"
cmp "$p/before.tsv" "$w/before/handler-keys.tsv"
cmp "$p/after.tsv" "$w/after/handler-keys.tsv"
```

To repeat the three fault controls, make a separate copy of the candidate
archive for each. Swap the first two rows of `ROWS`, replace
`1_000_000.0` with `100_000.0`, or remove the quotes around `{text}`
in the pair formatter. Run the focused `handler_and_variants` command
recorded in [offline.log](offline.log) on each fresh copy.
