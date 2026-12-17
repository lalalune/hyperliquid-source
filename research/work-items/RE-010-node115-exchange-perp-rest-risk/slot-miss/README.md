# RE-010 #3919 exchange | Which removal skips the account decrement?

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Before and after on 4916578ffc202b9e182cf9fddaf99fa232eb3444. MIT.
Repeated both test suites on b2cffc95e60406f12b5606f5d4aae0a771b4c430.
The refreshed main has the same book and removal sources.
Extends bf6830878833b7a8f234eac148e5963e6b7e58a9, whose production
edit was blocked by file scope. Its original offline.log (base
db10a157849d720c7ca8d08b67786e591fcdc0e1) reproduced byte for byte
on 84b1de1958661a6d6ee275e6595820e2875229f1 with that test.

## Evidence

Change types: non-ui

Proof of change: Cancel and exhausted-maker removal used to subtract
one account order even on a per-user slot miss. Both now preserve 3
on a miss and leave 2 on a hit. Both still attempt release with the
original reservation. See ../maker-fill for the zero-remainder call
at 0x23edc8e to the same removal routine and ../cancel-release for
the requested size in R9.

Runtime logs: offline.log contains original ELF VAs, bytes, static traces,
controls and the Rust diff. At 0x23cf52a the qword at rsp+0x10 indexes
0x110-byte slab rows. It becomes the free-list head at 0x23cfa18 after
the vacancy write. At 0x23cfedf the lookup takes the same book+0xe8
base saved in RBP at 0x23cf271 and a 20-byte user copy. On the existing
entry path the selected row leads to a tree at +0x40. At 0x23d0194 R11
reloads the saved slot. The unsigned search compares it at 0x23d01c5
against keys starting at node+8 (initial RSI is -1). A null root at
0x23d01a0 or exhausted height at 0x23d01f0 jumps to 0x23d0268. Equality
alone reaches the tree helper at 0x23d0221 and count call at 0x23d025e.
Both misses reach release at 0x23d029c via relocation 0x64e5a48.

Test results: 15/15 null-root and leaf searches followed the expected
edges. Redirecting each miss to 0x23d01f9 independently introduced the
count call. The offline interpreter starts at 0x23d018f with the selected
row, records three direct callees with stub returns and stops before release.
It separately interprets 0x23f673f..0x23f674f with a resolved account row
as in ../rest-count. No captured execution or byte matching. The same
two tests failed on base (before.log) and passed in debug and release
alongside 24 trading tests (after.log). Both profiles matched the
four projected rows. Adjacent maker-fill, rest-count and cancel-release
comparisons also agreed in both profiles.

## Membership inference and limits

In src/node115-orderbook/src/matching.rs, open_order_count is the
length of the user's slot set. Only unlink_resting_slot removes from
it. A successful cancel unlinks exactly one order. apply_perp_fill
checks the best FIFO head, excludes self trade and reduce-only makers,
uses unbounded risk and caps its IOC at that head. On exhaustion it
can only unlink that maker and cannot rest. Under this exclusive book
borrow the set length drops exactly when slots.remove(&slot) succeeds.
This signal would be insufficient for a multi-maker sweep.

src/exchange/src/perp_rest_risk.rs uses that drop only to guard account
mutation. Partial fills skip the snapshots. The test changes the owner
of slot 1 (OID 42, best bid) through OrderRelations without reindexing.
Slot 0 (OID 41) stays indexed for the queried user. Missing clearinghouse
data probes entry into release. Reachability of stale membership in normal
operation, helper closure and rollback remain unknown. Next trace index
maintenance before removal. No gate or equivalence claim.

## Reproduce

From root after make index fde-index. For before.log run the following
on base with just the new test added (expected exit 101). Logs retain
test output and hashes without compiler warnings or build paths.

```bash
set -eu
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/re3919/target
sha256sum src/exchange/{src/perp_rest_risk.rs,tests/perp_removal_slot.rs}
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml --test perp_removal_slot -- --nocapture --test-threads=1 2>&1
```

On the fixed tree, use Bash. The sibling checks below use temporary
copies with only the packet and Cargo output paths adjusted.

```bash
set -eu
export RUSTUP_TOOLCHAIN=stable CARGO_TARGET_DIR=$PWD/work/re3919/target
w=work/re3919
mkdir -p "$w"
q=research/work-items/RE-010-node115-exchange-perp-rest-risk/slot-miss
rustfmt --edition 2021 --check src/exchange/{src/perp_rest_risk,tests/perp_removal_slot}.rs
PYTHONPATH=tools python3 -B "$q/probe.py" >"$w/slot-target"
grep '^indexed=' "$w/slot-target" >"$w/expected"
cat "$w/expected" "$w/expected" >"$w/both"
for profile in debug release; do
  args=()
  if [[ $profile == release ]]; then args+=(--release); fi
  cargo test --offline --locked --manifest-path src/exchange/Cargo.toml "${args[@]}" --test perp_removal_slot --test trading -- --nocapture --test-threads=1 >"$w/$profile.tests" 2>"$w/$profile.build"
  grep -o 'indexed=.*' "$w/$profile.tests" >"$w/$profile.actual"
  diff -u "$w/both" "$w/$profile.actual"
  echo "$profile"
  grep -E 'indexed=|^test result:|perp_removal_counts' "$w/$profile.tests"
done
for suite in maker-fill rest-count cancel-release; do
  sed 's@lib=src/exchange/target/@lib=$CARGO_TARGET_DIR/@;s@q=$(dirname "$0")@q='"$q/../$suite"'@' "$q/../$suite/check.sh" >"$w/$suite.sh"
  bash "$w/$suite.sh" >"$w/$suite.log" 2>"$w/$suite.build"
  grep mismatches "$w/$suite.log"
done
```

Static disassembly used for offline.log, with ELF virtual addresses.

```bash
b=artifacts/node/115/hl-node
sha256sum "$b" tools/x86_115.py src/exchange/{Cargo.lock,src/perp_rest_risk.rs,tests/perp_removal_slot.rs} src/node115-orderbook/src/matching.rs
rustc -V
cargo -V
python3 -V
objdump --version | head -1
grep -E '^0x(23ce3e0|23f6680|4487db0)\b' work/index/node-115-fde.tsv
readelf -Wr "$b" | grep 64e5a48
for span in 23cf23b:23cf279 23cf52a:23cf554 23cf980:23cf9b1 23cf9ed:23cfa1f 23cfeb0:23cff14 23d0006:23d0016 23d0184:23d02a2 23f673f:23f674f; do
  objdump -dw -Mintel --start-address=0x${span%:*} --stop-address=0x${span#*:} "$b" | sed -n '/^ /{s/ <.*//;s/[[:space:]]*$//;p;}'
done
```
