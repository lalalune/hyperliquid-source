# RE-007 · Both sides of child netting in node #115

Issue #3916, risk component. Linux x86-64 `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `92cb123f50d8438617418cc0174e0dba36304d9d`.

## Observations

The netting loop calls through `0x64e4f70` at ELF VA `0x447bf74`.
The destination FDE covers `0x4486790..0x44868e7`, file offset `0x4485790`.
It copies the two 20-byte addresses at +0xf8 and +0x218 and loads asset,
price and quantity from +0x248, +0x240 and +0x250. The reciprocal multiply
and subtraction at `0x4486820..0x448683e` give the remainder modulo 10,000.
The unsigned bounds comparison precedes the 96-byte row lookup at +0x20.

A block of seven pointers at rsp references the address pair, clearinghouse,
full asset, quantity, price, local mark and the candidate reference.
Both `0x44868a8` and `0x44868b7` call `0x469b990` with that block and
side indices zero and one. No conditional branch separates them.
The caller packs the low bits into AX with mask 0x101. The consumer tests
the complemented result against the same mask at `0x447bf84`.

## Reconstruction and limits

[The Rust caller](../../../src/clearinghouse/src/netting_margin.rs)
uses [child netting](../RE-010-node115-child-netting/) for candidate roles,
[the oracle edge](../RE-001-node115-loc-edge-44868d7/) for the bounds
failure and [the position family](../risk-position-family-115/) for
the helper's three outcomes. Option<bool> is inferred from those outcomes.
The projection trait supplies account totals and position update results.
It is a local interface at the account offset. No native trait object,
map representation or live state integration is claimed. The helper is
unmatched and recorded separately, as are the still-open questions of
linked data placement, panic body and exception metadata identity.

An inline address map with direct row indexing yielded 376 bytes. Separate
address and slice queries plus 32-bit side indices give 343. Both source
and target have one complete 343-byte extent. Zero raw-equal bodies, one
relocation-qualified, zero extent mismatches. 330/343 bytes agree raw and
327/327 agree outside four disp32 fields, all addend -4. PLT32 offsets
281 and 296 resolve to the side helper. PC32 offset 330 selects `0x648ba20`
(oracle.rs 433:18). GOTPCREL offset 339 selects `0x64df620` → `0x1680cbf`.
Next compare the position copy and floor calculation in the 783-byte helper.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
(LLVM 22.1.2). See [offline.log](offline.log) for the focused test runs.

Proof of change: the registry previously lacked the two-side caller.
[records.json](records.json) pins inputs, build, both hashes, differences,
operands and rejected mutations. [source.hex](source.hex) is rustc output.

Runtime logs: offline.log and records.json cover repeated compilation, a
short body, changed side, redirected call and missing relocation. No captured
code was executed. No risk gate changes.

```sh
N=research/work-items/RE-007-node115-netting-margin
objdump -d -Mintel --start-address=0x4486790 --stop-address=0x44868e7 artifacts/node/115/hl-node
python3 "$N/verify.py"
python3 -m unittest tests.test_risk_closure_115 tests.test_risk_position_family115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$N" && sha256sum -c MANIFEST.sha256)
```
