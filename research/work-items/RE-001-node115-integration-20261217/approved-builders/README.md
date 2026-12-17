# RE-012 · #3921 · Owner-specific approved builders

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
This reconstructs successful `approvedBuilders` output on valid, ordered
approval maps. A missing owner yields `[]`. Each present key yields a
quoted full-width lowercase address. The previous integrated handler
returned height, owner and fee metadata in an object. The standalone
handler returned the aggregate list, exposing other owners' keys.

## Target evidence

[verify.py](verify.py) first reproduces the complete [request and
response linkage](../info-query-links/) and checks its two recorded
outputs. [trace.txt](trace.txt) records the additional indexed FDE
bounds, body digests and selected raw instructions. Addresses below are
target virtual addresses.

* The value constructor names `approvedBuilders` and `user` from
  `0x456720` and `0x459fa4`. Arm 50 at `0x2975885` takes 16+4 bytes
  at +8 and +24. Its boxed poll leads through `0x297a3f0` and
  `0x29c4ef0` to `0x2a4e390`. The guard takes 16+4 bytes at +16
  and +32. Both paths load the base at +0xb00, add 0x1348 and call
  `0x2ef4050` through GOT `0x64e7090`.
* The reader selects the index at +0xb0 and calls `0x2eeae10`.
  Its single-entry and probed comparisons cover all 20 bytes at
  record +0xe8. A null result selects the empty vector (0, 1, 0).
  On a hit it tests +0x80 by negation. Signed overflow selects the
  tree. Otherwise +0x88, +0x90 and +0x98 supply pointer, head and
  length. Three shifts by five address the two contiguous spans.
* Collector `0x2ee54f0` handles tag 2 with 32-byte steps and swaps
  spans on exhaustion. Its other iterator calls `0x2f07b70`. That
  helper descends first children at +0x140, checks length at +0x13e,
  follows parent indices at +0x13c and selects keys at +0x60 + 20*i.
  Both first and subsequent copies load 16 bytes and four more at +16.
  The result stride is 20. Neither iterator projects the fee word.
* Ascending byte order is inferred for valid maps from the companion
  reader `0x2a43d70`, its +0x80 search `0x24c65e0`, and the
  [exchange approval lookup](../../RE-010-node115-exchange-builder-fees/).
  The tree and compact searches compare 20 bytes through the same
  `memcmp` slot `0x64dfb50`. The collector preserves iterator order.
  The reconstruction uses the existing ordered (owner, builder) map,
  with an inclusive owner range in the snapshot. It keeps the public
  aggregate field available for existing callers.
* Ready tag 52 reaches `0x2f00ca7` and builder `0x2ef6f80`.
  The success path sets 200. Writer `0x2eb1d90` emits brackets,
  commas and a call per 20-byte key to `0x2ede1b0`. That writer
  inserts quotes and clears the compact flag before `0x2eabb50`.
  Its little-endian prefix 0x7830 and alphabet at `0x455d40`
  account for the 42 bytes within each quoted address.

## Comparison and controls

[Linux transcript](offline.log) with selected command output, failure
assertions, test counts, release SHA-256s, symbol addresses and TSV
digests. The main paired comparison
uses `429d9d6e3d2e3607b6197bc35daf386fabe9b391`. This includes the
separate user and DEX abstraction work at `900761e8c`.
`paired-pre` has the original source. `paired-post` applies only this
three-file change. Earlier runs used `490427d3aa2579a1e0b9e2356687f1e608ad7198`
and `5869894ee5d5e4654c34d5ac456dabc394854825`. All unpatched
input trees were checked against the Git blobs for `src`,
`research/components.json` and `rust-toolchain.toml`.
Cargo metadata substitutes `<src>`, `<home->` and `<build->` for the
three absolute roots before hashing. Both sides have the same graph.
Linux binary hashes and call sites identify these builds only. The
revised release handler calls the new helper at `0x8dd71 → 0xb6af0`.

The Python expectation uses constants recovered from the target, with
a reference owner and 20 synthetic owners each differing in one byte.
Counts cover 0 through 10. The 100 inserted pairs include zero,
leading-zero and all-ones keys. Three alternate fills change non-key
storage across 1,449 compact views and 63 synthetic single-leaf views.
Each nonempty case flips one bit at each offset of its first key.
Reversing multi-key sequences changes the expectation.

[probe.rs](probe.rs) appends a test to a **copy** of the private
HTTP module. It inserts the pairs backwards into a local synthetic
engine, calls the private in-process handler and checks a real engine
snapshot through `InfoApiServer`. It also checks removal, reapproval,
a local engine rejection at ten entries, a rate update and five
malformed owner cases. The local fee registry rejects the eleventh
key. The [separate #115 writer proof](../../RE-010-node115-builder-approval-source/)
shows that an insertion at count ten can succeed and that a subsequent
nonzero write at count eleven fails. This probe uses the engine as a
fixture source and leaves its write-side discrepancy open. The read
path imposes no count limit.

Each original handler missed 24/24 valid expectations
and 5/5 invalid statuses. Revised versions had zero mismatches.
The existing 55-request probe changed one of 110 initial-state
bodies, integrated row 50. [controls.py](controls.py) independently
introduces a cross-owner leak, reverse traversal, uppercase digits
and a dropped maximum key in disposable source copies. All four faults
fail the new regression test and restoration passes.

The first archive lacked the vault cache fixture. The log preserves
that error. Restoring the exact fixture allowed the earlier crate tests
to run. The new paired comparison passed 40 original and 42 revised
crate tests. Existing dependency warnings include a C diagnostic emitted
as a Cargo warning. Release links succeeded.

## Reproduce offline

Run from the repository root with the verified artifact, Python 3.12,
Capstone 5.0.7, cached locked dependencies and Rust 1.95.0. The comparison
runs in disposable source archives with fresh output directories. The logged
runs used independent Cargo homes in a network namespace with only
loopback. There are no listeners in either selected probe.

```bash
set -euo pipefail
p=$PWD/research/work-items/RE-001-node115-integration-20261217/approved-builders
tmp=$(mktemp -d)
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" > "$tmp/cases.tsv" 2> "$tmp/trace.txt"
cmp "$tmp/trace.txt" "$p/trace.txt"
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_NET_OFFLINE=true CARGO_INCREMENTAL=0
export CARGO_BUILD_JOBS=3 RUST_TEST_THREADS=2 CARGO_TERM_COLOR=never
rev=429d9d6e3d2e3607b6197bc35daf386fabe9b391
change=$(git log -1 --diff-filter=A --format=%H -- "$p/verify.py")
test -n "$change"
for which in base candidate; do
    work="$tmp/$which"
    export INFO_QUERY_OUT="$tmp/logs-$which" CARGO_TARGET_DIR="$tmp/build-$which"
    mkdir "$work" "$INFO_QUERY_OUT"
    cp "$tmp/cases.tsv" "$INFO_QUERY_OUT/"
    git archive "$rev" -- src rust-toolchain.toml \
        research/work-items/RE-012-node115-vault-summaries-{response,cache-read}/records.json |
        tar -xf - -C "$work"
    if test "$which" = candidate; then
        git diff "$change^" "$change" -- src/info-api/src/handler.rs \
            src/info-api/tests/handler_and_variants.rs | (cd "$work" && git apply --whitespace=error-all -)
        git show "$change":src/hl-node/src/http_server.rs > "$tmp/integrated.rs"
        python3 - "$work/src/hl-node/src/http_server.rs" "$tmp/integrated.rs" <<'CODE'
from pathlib import Path
import sys
dest, integrated = map(Path, sys.argv[1:])
old, new = dest.read_text(), integrated.read_text()
a = "        InfoRequestKind::ApprovedBuilders"
b = "        InfoRequestKind::WebData2"
assert old.count(a) == new.count(a) == 1
arm = new[new.index(a):new.index(b, new.index(a))]
assert "approved_builders_response" in arm
# The logged baseline predates the integrated user guard in c46974238.
arm = arm.replace("ApprovedBuilders if user.is_some() =>", "ApprovedBuilders =>")
dest.write_text(old[:old.index(a)] + arm + old[old.index(b, old.index(a)):])
CODE
    fi
    (
        cd "$work"
        cargo metadata --format-version 1 --manifest-path src/hl-node/Cargo.toml \
            --locked --offline > "$INFO_QUERY_OUT/graph.json"
        cargo test --release --manifest-path src/info-api/Cargo.toml --locked --offline
        cargo rustc --release --manifest-path src/hl-node/Cargo.toml --bin hl-node \
            --locked --offline -- -Clink-arg=-Wl,-Map="$INFO_QUERY_OUT/hl-node.map"
        for test in approval_probe route_probe; do
            dest=src/hl-node/tests/$test
            mkdir "$dest"
            cp src/hl-node/src/http_server/*.rs "$dest/"
            probe="$p/probe.rs"
            name=approved_builders_probe
            if test "$test" = route_probe; then
                probe="$p/../info-query-links/probe.rs"
                name=query_link_probe
            fi
            cat src/hl-node/src/http_server.rs "$probe" > "$dest/main.rs"
            rc=0
            cargo test --release --manifest-path src/hl-node/Cargo.toml --locked --offline \
                --test "$test" -- --exact "$name" --nocapture > "$INFO_QUERY_OUT/$test.log" 2>&1 || rc=$?
            if test "$which/$test" = base/approval_probe; then
                test "$rc" = 101
                grep -F '=[24, 24, 5, 5]' "$INFO_QUERY_OUT/$test.log"
            else
                test "$rc" = 0
                grep -F '1 passed' "$INFO_QUERY_OUT/$test.log"
            fi
        done
        sha256sum "$INFO_QUERY_OUT"/{cases,approvals,bodies}.tsv
        if test "$which" = candidate; then python3 -B "$p/controls.py"; fi
    )
done
python3 -B - "$tmp" <<'PY'
from pathlib import Path
import sys
a,b = [(Path(sys.argv[1])/d/"bodies.tsv").read_bytes().splitlines()
       for d in ("logs-base", "logs-candidate")]
assert len(a) == len(b) == 55
assert [n for n in range(55) if a[n] != b[n]] == [50]
assert b[50].split(b"\t") == [b"50", b"approvedBuilders", b"[]", b"[]"]
PY
```

The original paired probes used a 422 malformed-owner response.
The integrated handler retains the later missing-user guard from
`c46974238` and its 500 response for missing or short addresses. The
standalone model retains 422. The original comparison above removes
that later guard only in the historical replay.
Native rejection details, corrupt native maps, allocation behavior,
multi-level tree mutation, scheduler behavior, live HTTP transport,
other request semantics and full module acceptance remain open.
Only static target analysis and independent Rust were used.

## Integrated handler verification

The [integration log](integration.log) records two blockers encountered
while replaying the #3921 response on `b777d0d26`. The locked hl-node
build needed the bridge dependency on node115-staking added in
`f451f3776`. Cargo generated just that edge. Afterward, two of five
parallel checkpoint runs failed creating the same temporary directory
within a single clock tick. A process-local counter now distinguishes
the synthetic checkpoint homes. All 20 runs with eight test threads
passed, followed by 80 hl-node and 42 Info API test results across the
two suites. These are integration checks on synthetic data.

At `ff683f4da` the latest root lock already includes the bridge edge.
The integrated replay retained the new user guard and the vault
summary changes. The first trial without this guard failed the missing
address assertion in `tests/info_state.rs`. With it restored, 103
hl-node tests and 42 Info API tests passed. The loopback test uses
separate owners and confirms the exact lower-case string array before
and after deleting an approval. The older Linux probe remains pinned to
its original source and policy.
