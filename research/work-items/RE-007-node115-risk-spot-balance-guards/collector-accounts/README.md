# RE-007 #3916 • Mixed account balances through the spot guard call

Risk, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base b8f0e0a09ff79e008767f7f673c306085af7a4cb. Independent MIT Rust
in src/node115-risk-spot-balance-guards/src/lib.rs. Previously producer
and storage were tested separately. guarded_accounts joins them after
selection without asking callers to manufacture intermediate rows.

## Reproduce

Repository root on Linux x86-64, Python 3, Capstone and compiler as
logged, existing crate lock. replay.py builds the library and probe
twice via rustc --edition=2021 -O. Only these builds run natively.

    d=research/work-items/RE-007-node115-risk-spot-balance-guards/collector-accounts
    python3 -B "$d/replay.py" | diff -u "$d/offline.log" -
    (cd "$d" && sha256sum -c MANIFEST.sha256)
    cargo test --release --offline --locked --manifest-path src/node115-risk-spot-balance-guards/Cargo.toml

## Evidence

offline.log records full FDE hashes and ELF VA caller bytes. See
collector-fold, collector-storage and collector-dedup for callee bytes.
Start at 0x3bf45d4 with both token words loaded, first also at stack
+128, and r15 as loaded at 0x3bf45b1. Stop before 0x3bf4837.
x86_115 follows user construction, collection at 0x3c6ddd0, fold at
0x3914b40, deque lookup at 0x45584b0, insertion sort at 0x4371cb0,
dedup at 0x3d9b8d0 and caller iteration. The 0x3d9d170 hook models
one partition with spare capacity and passes the actual caller capture
to the fold. Shrink leaves the buffer in place. The memcmp hook uses
unsigned 20-byte order (slot binding in collector-storage). The report
hook counts zero arguments at slot 0x64e4ea8 resolved to 0x4524e40.
No target execution, normalization or new byte comparison.

Case lines give first and second token, account count, key span,
guard user, token, total, report count and every retained key with
both value words. Inputs alternate deque and leaf tree, including
missing and zero balances, repeated keys, equal tokens and maximum
words. Repeated accounts stress the collector without asserting that
the outer state normally contains duplicates.

## Results and limitations

Both builds matched 168/168. Reversing producer output lost 56 cases,
summing the token lost 142 and suppressing reports at saturation lost
84. All 14 crate tests passed. No registration or gate. This checks
ring outputs through 20 inputs. Earlier selection, scheduling, growth,
large sort, tree output and guard internals are outside this replay.
Next trace the guard at 0x3bf4950 for the constructed second user.
