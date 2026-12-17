# RE-007 #3916 — Which oracle updates reach validation?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Initial base `9d3d8090c07c4a2f917f0c0b1bd55335d88df662` for the test-first
failure and controls. Refreshed base in target.log, with unchanged clearinghouse
and interpreter inputs. Rust changes are src/clearinghouse/{src/lib.rs,
src/oracle_update.rs,tests/oracle_update.rs}.

## Evidence

Selected ELF VAs and bytes in target.log show the caller passing the word
at +0x39d0 through stack +0xa8 (context +0x78) at 0x2753d3b. The unsigned
jbe at 0x2d35b3a admits helper results through 9. Larger values yield 0xd2
before the count call. At 0x2d35c41 the word from +0x10 is added to that
call's result. Both cmovae instructions preserve all ones on carry. The jae
at 0x2d35c56 rejects equality or excess with 0xdd. Units are unsigned counts.
Book, classification and ring are inferred names from the parent packet.

rows.py uses the parent's digest-checking static interpreter directly,
without its Python prediction model. rows.log gives class, book word, ring
return, limit, little-endian output bytes and ordered hooks. The Rust tests
cover these 12 rows in order. The three validate traces use a deliberately
failing 0x156 reply to stop downstream work. Ok(()) means validation reached.
The other nine rows test two classification and seven count rejections.

## Reproduce from repository root

```sh
p=research/work-items/RE-007-oracle-update-dispatch-115/rust-bounds
export CARGO_TARGET_DIR="$PWD/work/3916/target"
sha256sum artifacts/node/115/hl-node tools/re007_oracle_dispatch_115.py
grep -E '^0x(2753b90|2d35a80)' work/index/node-115-fde.tsv
objdump -d -Mintel --start-address=0x2753b90 --stop-address=0x2753d40 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x2d35a80 --stop-address=0x2d35e7e artifacts/node/115/hl-node
PYTHONPATH=tools python3 "$p/rows.py" | diff -u "$p/rows.log" -
cargo +stable test --locked --offline -q --manifest-path src/clearinghouse/Cargo.toml --test oracle_update
cargo +stable test --locked --offline -q --manifest-path src/clearinghouse/Cargo.toml --lib
```

before.log shows the new test alone on base. after.log and lib.log show
2/2 and 41/41 passing. negative.log records three independent sed substitutions
on src/oracle_update.rs, each starting from the correct source and rerunning
the same focused command. All three failed as expected. Logs omit unrelated
dead-code warnings. Versions and unwind ranges are in target.log.

No captured execution, native ABI, compiled comparison, gate or full update
claim. Helper returns are synthetic, including extreme values whose reachability
is unknown. Next verify how 0x294ab40 counts entries across ring slices.
