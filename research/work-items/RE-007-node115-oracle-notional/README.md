# RE-007 · Oracle mark and signed size at 0x4485840

Issue #3916, component `risk`, based on `45f7ae21fb6ff961788b1c13e01143f1d6a032cb`.
Linux x86-64 `artifacts/node/115/hl-node` SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

The complete target unwind range is `0x4485840..0x448599f` in linked virtual
addresses. Calls at `0x2c4f28d`, `0x55bbddd` and `0x55bc86d` resolve through
slot `0x64e7ca0` to this entry.

* The multiply by `0x346dc5d63886594b`, shift by 11 and subtraction of
  10,000 times the quotient form the remainder. The bound at +344 is tested
  before the lookup. The vector pointer at +336 addresses 96-byte records,
  and the load at `0x448588f` selects byte offset 32 within the record.
* The map at +240 is searched with the full u64 key. The tree comparison at
  `0x44858ea` uses the incoming value saved in RCX. The flat branch passes
  the saved key by address to `0x45547e0`, checks for a hit and bounds, then
  wraps against capacity to reach the second qword of a 16-byte pair.
* Misses clear EDX and EAX. Hits use signed multiplication and SETO at
  `0x4485974`. In either case `0x448597b` combines nonnegative price with
  absence of overflow. A missing row and negative mark thus fail together.
  A missing row and nonnegative mark yield a valid zero.

The inferred Rust signature in `src/clearinghouse/src/oracle_notional.rs`
uses Option of i64 for the validity word and payload. The names mark, size
and notional describe the inferred units. The function itself performs no
rescaling. Other state fields and initialization remain unknown.

## Comparison

An initial direct match over the two map variants with a borrowed search key
produced 363 bytes. Factoring the reference lookup into an inlined function
reproduces all 351 bytes in extent. Two independent ThinLTO builds agree.
One complete caller was compared, zero raw-equal, one relocation-qualified,
zero extent mismatches. 341/351 bytes agree raw and 339/339 outside the
following four-byte relocation fields, all with addend -4.

| Offset | ELF type | Linked destination |
| --- | --- | --- |
| 240 | PLT32 | `0x45547e0` deque search |
| 341 | PC32 | `0x648ba20` oracle.rs 433:18 |
| 347 | GOTPCREL | `0x64df620` → `0x1680cbf` bounds panic |

The local search wrapper is 291 bytes versus 289 in the target. Both hashes
are retained separately. The [foundation search packet](../RE-001-node115-foundation-map-search/)
already accounts for the target as rust-alloc. No duplicate window is registered.
The helper, panic implementation, source locations and overall linked layout
are outside this caller comparison. No gate changes. Next inspect how the
callers handle the invalid result and aggregate signed values.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, GNU binutils 2.42, rustc 1.95.0
and LLVM 22.1.2. Run the following from the repository root.

Proof of change: the registry previously omitted this FDE. The verifier
checks the target and object unwind ranges, symbol size, all three linked
operands and three callers. Tests cover wrapped keys sharing a local price,
both signs of overflow, a missing size and the bounds panic.

Runtime logs: [offline.log](offline.log), [records.json](records.json)
and [source.hex](source.hex) retain commands, build inputs, both body hashes,
raw differences and rejection of four mutations. Only Rust source builds and
offline tests execute. The probe preserves function references for inspection.

```sh
P=research/work-items/RE-007-node115-oracle-notional
objdump -d -Mintel --start-address=0x4485840 --stop-address=0x448599f artifacts/node/115/hl-node
python3 "$P/verify.py"
make fde-index
python3 -m unittest tests.test_risk_closure_115 tests.test_clearinghouse_margin_user_state_115 -v
cargo +1.95.0 test --offline --locked --manifest-path src/clearinghouse/Cargo.toml
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
