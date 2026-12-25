# RE-005 #3912 action-wire full validator root

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
Base b1d4f373ffd42dbc670bd622fe5e267de396600f. Independent MIT Rust
src/node115-signed-action-four-field/src/delayed.rs tested SHA-256
ab915db6112e5f308d3713f0e23b4dbeefcc68ad9a7bf7910ff7898bb71ce04e.

## Evidence

Change types: non-ui

Proof of change: the previous multilevel replay stopped at separator
index four. This fixture fills all eleven root keys and twelve leaves
with eleven keys each, storing the leaves in reverse physical order.
The root occupies the last 640 bytes. The Rust regression checks all
143 formatted entries with zero addresses, the final epoch, truncation
by one byte and four damaged counts, links or pointers.

Runtime logs: offline.log includes the ELF VA dispatch slots, FDE
hashes, disassembly (text offset VA minus 4096), direct bytes and
delayed hashes. Both actions reach 0x23cbb37 then 0x220b6bd calls
[0x238cb30,0x238cd55). At 0x238cc80 before the load, replay records
RAX, R8 minus root and RSI across discovery retries. The final triple
10,632,1 confirms 0x238cc5b and 0x238cc5f select the twelfth child
at +0x278. The separate calculation at 0x238cd01..0x238cd09 returns
the separator at +480 (key 132), followed in the wire by 133..143.
Simulated allocations start at input +0x4000 beyond the 8320-byte pool.

Test results: both tags emitted dc008f. All four Rust outputs matched
the scalar static model, including inline and borrowed delayed agreement.
26 invalid adapter requests rejected. tests.log includes both Cargo runs.

## Reproduce

From repository root with versions in offline.log, sibling
validator-profile-leaves, type-only-and-schedule and account-vault-records
probe (rustc --edition=2021 -O) and unchanged crate lockfile.

    p=research/work-items/RE-005-node115-delayed-action-wire/validator-profile-full-root
    python3 "$p/compare.py" >work/full-root.log
    cmp "$p/offline.log" work/full-root.log
    c=src/node115-signed-action-four-field
    cargo test --offline --locked --manifest-path "$c/Cargo.toml"
    cargo test --offline --locked --release --manifest-path "$c/Cargo.toml"
    (cd "$p" && sha256sum -c MANIFEST.sha256)

Synthetic static analysis only. Existing encoder behavior unchanged.
No malformed native tree claim, compiled comparison, normalization,
registration, helper or relocation closure or gate requested. Next verify
the profile count branch and sequence marker thresholds.
