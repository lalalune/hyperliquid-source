# RE-004 · #3913 · Fee selection, volume and settlement at boundaries

Component `fees`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `e8622d3b0388aaf164e6d9a69a059125e80301e5`. Addresses below are ELF
virtual addresses. The scripts interpret pinned instructions against synthetic
memory with the existing offline fixtures. No captured program was launched.

## Reproduce

Use the repository root, the verified node artifact, Python 3.14.10,
Capstone 5.0.7 and Rust 1.95.0. The crates use their committed locks.
The node test used the host OpenSSL 3 headers and libraries, CXXFLAGS
`-include cstdint`, test debug level 0 and a static RocksDB built locally
from the vendored sources. The node log retains the test lines only.

```sh
set -eu
q=research/work-items/RE-004-i3913-fees-review-boundaries
mkdir -p work
for name in replay volume path spot; do
    python3 -B "$q/$name.py" >"work/$name.log"
    diff -u "$q/$name.log" "work/$name.log"
done
python3 -B -m unittest tests.test_agy_fees_identity_closure_115 \
    tests.test_fees_binary_inventory_115 tests.test_fees_unwind_115
for c in fees fee-active-scaling fee-point-classifier raw-threshold fee-window-scan \
    fee-failure-selection fee-map-iteration fee-schedule-compose fee-trial; do
    cargo test --locked --offline --manifest-path "src/node115-$c/Cargo.toml"
done
cargo test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib fee_tiers::
(cd "$q" && sha256sum -c MANIFEST.sha256)
```

## Evidence

- Change types: non-ui
- Test results: [268 Rust tests in nine crates](rust.log), [seven node fee-tier tests](node.log) and [11 identity, inventory and unwind tests](identity.log).
- Proof of change: [selector and distribution](replay.log), [volume writer](volume.log), [maker path](path.log).
- Runtime logs: [four source mutations and restored runs](controls.log). Each header specifies the exact substitution and filtered Cargo command used on disposable copies. The node control used the identical fee tier source on the earlier local build.

### Lookup and volume writes

The perpetual writer at `0x44896f0` uses the table at DEX +0x3c0. The Rust
`VolumeMap<48>::fill_scale` reads the row count at +0x10. Zero and one rows
need no index. For larger tables the hash at `0x47172c0` consumes one asset
word and length eight (`0x4717327..0x471733b`). The probe at `0x3ed2910`
matches the high seven hash bits then the full asset at row +0x28. The scale
and tag come from +0 and +8. The 32-bucket fixtures both reach the second
group at `0x3ed29b2`. Asset 7 returns (925925, 9259259, 231481) on a hit and
(9259259, 9259259, 9259259) on a miss. Rust consumes the exported index bytes,
checks the high asset word and rejects an out-of-range row. Invalid snapshot
panics are Rust guardrails. No target panic ABI is assumed.

In both user and aggregate trees, one new date splits full 143- and 1,727-row
trees into heights two and three respectively. Existing dates near u64::MAX
instead saturate with three writer reports. The log also counts subsequent
reader reports. The comparison checks logical rows and window outputs,
independent of host BTreeMap allocation and fanout.

### Tier, quote and credit

[Replay](replay.py) checks both selectors at `0x54c2af0` and `0x54c4510`
with synthetic volume inputs. At volume 15 a supplied VIP vector with
thresholds 20 then 10 selects the second row. Schedule admission is separate.
The aggregate reader at `0x54c7cce` drops December 18 between January 1 and 2.
At `0x3c1ae50` the share 100500/100000 pays the row for 100 units after
truncation. For 1000 the computed 1005 exceeds the available amount and the
remainder recipient gets 1000.

[Path](path.py) supplies reader results to the selector fixture, decodes the
selected rates and passes the actual 0x88-byte quote from `0x3c15ba0` to
the perpetual writer. On January 1 the maker fraction is 11/18. A maker
rate of 0.00012 on 123456789000 charges 14814814. The write credits 9259259.
On January 2 both volumes are 9259270 and a rate of -0.00001 rebates 1234567.
The selectors use fresh prior state and the fixture hook for combined input
lanes. Unchanged-state suppression and upstream schedule provisioning are
outside this replay.

### Spot quotes through settlement

[Eight cases](spot.log) run both participant sides with the builder option
present or absent and the trial and referral jointly on or off. The
[interpreter driver](spot.py) uses the existing RE-010 outcome and credit
fixtures. It observes the return of `0x3c16680` at `0x3c11fd0` inside
`0x3c11de0`. For a classified base and one unit available, the ask keeps
all 136 bytes via `0x3c0ef8c`, including a trial of 21000 and referral of
1050 in the active cases. A bid without a builder keeps tag 2. A bid with
a builder replaces its quote with a debit and builder payment of one.

The driver passes the resulting side +0x38 bytes into `0x3c10000` using the
writer fixture's price-first layout. The outcome fixture uses asset first.
User identity, price, lots, asset, taker and mode correspond across fixtures.
The consumer's reshuffle, map lookups and allocation are fixture boundaries.
Builder splits are empty. No pointer rewrite is required. The Rust comparison
checks the user and builder maps, volume totals, daily lanes and exchange
day. [Feeding the original quote](spot-control.log) in place of the stored
record fails the comparison. This closes the record handoff for these eight
cases only.

### Reserve boundary and PR #25298

The call at `0x471800b` enters `0x3ec7a90`. At `0x3ec7b64` the GOT slot
`0x64e6340` resolves to `0x3ee1cc0` with one pending insertion. At
`0x3ee1cce` the target adds the live count at +0x18 before the compare at
`0x3ee1d10`. The unsigned in-place branch therefore requires
`items + 1 <= capacity / 2`. See the existing [sparse](../RE-004-fee-active-scaling-rust-115/sparse-reserve/)
and [dense](../RE-004-fee-active-scaling-rust-115/dense-reserve/) captures.
For capacity 14 the fixed-storage adapter can reclaim with six live rows.
Seven requires replacement and returns Rehash. The proposed strict greater-than
test fails this case in [controls.log](controls.log).

### Reproducing the fee identity check on main

At `dc642856bd8e8b560d63889144c9fc6f8c9a42f1` the fee verifier stopped
before comparison on one global overlap. The two Foundation registrations
at `0x159ce70..0x159d51e` named the same 1,710 bytes, source slice,
target digest and relocation record. See [the comparison and both verifier
results](registration.log). The verifier requires a disjoint registry,
so the existing tools could not run the fee audit with both entries.

The fix retains the hash-pinned `swarm-unknown-large-1226.json` entry and
removes only the repeated row from `re-002-i11389-vendor-wave9.json`.
The second function at 0x173edc0, both code bodies, the imported evidence,
the verifier and the fee denominator are unchanged. To reproduce from the
root, run the following on the named base and then on this revision.

```sh
python3 -B research/work-items/RE-004-node115-agy-fees-identity-closure/verify.py --self-test
```

On base `1ba974d2219c021e4f5ce6207e12407b087d5fa0`, `make catalogue-check`
then stopped while rendering the required progress table at
`tools/catalogue.py:743` with `KeyError: 'label'`. The sole missing label was
the second row at 0x173edc0. Its ID, extent and source hash match
`records[1]` in [the original build](../RE-002-i11389-vendor-wave9/records.json).
The registration uses that record's existing label. No byte range or
source data changed in this step.

## Results and limitations

No new gate requested. The [existing identity comparison](../RE-004-node115-agy-fees-identity-closure/)
covers 488 placed bodies (728,731 bytes), including the two library writers.
The independent Rust additions are semantic comparisons. No fresh two-build
byte comparison, normalization mask, new helper or relocation identity, live
service integration or whole-node equivalence is claimed. The next question
is how a nonempty builder split survives cloning and release across the
spot consumer's two layouts.
