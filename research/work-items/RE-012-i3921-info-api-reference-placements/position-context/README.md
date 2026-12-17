# RE-012 #3921 Info API position context

Linux x86-64 node #115 SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Working revision 4da700dd6a40da3f22a689e80e232894c0550eb8. Component info-api.

## Evidence

Change types: non-ui
Runtime logs: [static target and comparisons](offline.log), [offline Rust tests and regressions](tests.log).
Proof of change: Previously TierStore::project needed a chosen group, marks, assets and a scan enable decision. PositionContext::project takes the record loaded at 0x2c7fda8 and follows the routing pointers through price selection. In the caller FDE the flat exit precedes this load. A nonzero route byte chooses record +16 with R12 zero. Otherwise +8 supplies R14 and route +8 supplies R12. Record +24 points to the 16+4 bytes copied twice. With R12 nonzero and mode zero, calls at 0x2c80013/23 precede checking the quotient against state +0x1340. The first returned word via the latter pointer becomes RBP. Other modes clear RBP. At 0x2c7fe8d R14 becomes [state+0x1338]+1296*quotient. Stack +0x70 enables the scan and +0x110 receives RBP. Without state the store through R15 disables it. Assume normal return of 0x44e0810.

R14 supplies marks (+336/+344), asset rows (+8/+16) and group (+80). At 0x2c80135 RCX carries this exact context, RDX the copied key address, R8 the optional word and R9 the product. The scan reuses RCX for the selector at 0x2f0642b and looks up the account after margin at 0x2f065fd. Independent Rust defers the available-margin callback until then.

Test results: Both rustc builds matched all 360 synthetic inputs including 16 exact price bit patterns. Distinct marks and tier scales distinguish adjacent groups and the direct alternatives. Callback traces cover disabled scans, mode zero before bad group, absent marks, truncated arrays, bad divisor and tier miss. Complete stable arrays required. Snapshot errors are local controls. Prior selector and caller results retained.

## Reproduce

From repository root with work/ present. Versions, source hashes, VA ranges, text bytes (file offset VA minus 4096), FDEs, relocation records and rejected bit flips in offline.log. The Python oracle assigns expected outputs by fixture identity. The sibling position-store-ring harness compiles the local check.rs at opt levels 0 and 3.

```sh
export RUSTUP_TOOLCHAIN=1.95.0 CARGO_TARGET_DIR=$PWD/work/info-target
p=research/work-items/RE-012-i3921-info-api-reference-placements
python3 -B "$p/position-context/replay.py"
for crate in node115-risk-candidate-scan info-api; do
 cargo test --locked --offline --quiet --manifest-path src/$crate/Cargo.toml -- --test-threads=1
done
for t in position-store-tree/compare position-store-ring/compare position-caller-scan/replay; do
 python3 -B "$p/$t.py" | tail -2
done
make verify catalogue-check
```

Only independent Rust executed. No lockfile changes, native execution, byte comparison, masks, registry or gate request. The two callbacks are supplied observations. Next resolve the 20-byte account lookup and helper subtraction. Response serialization remains open.
