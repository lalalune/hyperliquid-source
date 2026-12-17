# RE-010 #3919 | Listed perpetual removal before a failed release

Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 390810aee821e9ce4e11e77479e7afa74942c833. MIT.
Review lead only, git show refs/remotes/origin/review-11149
(7adac285933c50483f273e3400e0e67514ae64f7).

## Evidence

Change types: non-ui

Proof of change: Main already routes ordinary cancellation and exhausted
makers through finish_perp_removal. Existing sibling rest-count and
maker-fill probes cover successful release. The new trading test observes
ordering when release cannot finish. With three account orders assumed,
a partial fill leaves three. Cancel or exhaust the remaining three lots
with the oracle vector empty and both paths leave two before returning
AfterUnlink. A second cancellation sees NotFound and leaves two.

Runtime logs: target.log gives ELF VAs and original bytes. On the
index-hit path 0x23d025e calls 0x23f6680. At 0x23f673f..0x23f674f
the +0x20 qword is decremented once if positive. The subsequent call
at 0x23d029c resolves via 0x64e5a48 to 0x4487db0. Its unsigned
bounds branch at 0x4487ecf precedes ledger update and follows count
mutation. The test uses Rust MissingOracle as a probe of this order.
The ELF calls through 0x64df620 on failure. Its recovery behavior
and any outer rollback remain unknown. The miss at 0x23d01f0 can
skip the count call. Main lacks a separate secondary-index miss
signal here. No new listed flag or extra decrement was introduced.
Next trace that index independently. No captured execution, masks,
function equivalence or gate claims.

Test results: before.log and after.log contain the trading test output
on base and after adding coverage. controls.log shows expected failures
on temporary changes to finish_perp_removal alone. For double, replace
saturating_sub(1) with saturating_sub(2). For late, move the final
release_perp_rest call with ? ahead of count lookup and return Ok(()).
Run each separately with the test filter below, then restore the source.
The restored suite passed. The default pinned toolchain attempted a
sync and failed on a read-only rustup temp directory. Used installed
stable as recorded in target.log.

## Reproduce from root

    make doctor verify
    make index fde-index
    b=artifacts/node/115/hl-node
    sha256sum "$b" src/exchange/{src/perp_rest_risk,tests/trading}.rs
    grep -E '^0x(23ce3e0|23ebea0|23f6680|4487db0)\b' work/index/node-115-fde.tsv
    readelf -Wr "$b" | grep 64e5a48
    for span in 23d01ec:23d01f2 23d0221:23d0226 23d025e:23d02a2 23f673a:23f6753 4487ec5:4487ed5 4487f8d:4487f9a; do
      objdump -d -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | sed -n '/^ /{s/[[:space:]]*$//;p;}'
    done
    export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/re3919/target
    cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading -- --test-threads=1
    cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test trading perp_removal_counts_once_before_failed_release
