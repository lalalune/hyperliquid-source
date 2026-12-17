# RE-009 • Checkpoint scan errors and exact-height consumption

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Based on `043140db1f03cf49f10d462436a5f385ad28abb3`.
This follows the [home and marker checks](../RE-009-node115-checkpoint-home-selection/README.md)
through the vector return and its [restore caller](../RE-017-node115-restore-input-pair/README.md).

## What the scan returns

0x4468e30..0x44699c0 obtains the directory-only listing, clones its tree at
0x4468fa4, calls the height path producer via 0x64e1208 and reverses the
result in 24-byte units at 0x4469030. It parses the last component with
an unsigned multiply and checked add for long inputs. A lone sign is
skipped. The plus test at 0x4469195 also advances past a leading plus in
a longer spelling. See [canonical paths](../RE-017-node115-restore-canonical-heights/README.md)
for the earlier stage where aliases are converted to a numeric value.

The regular-file predicates at 0x44692a6 and 0x4469308 accept the global
or uppercase EVM marker. An accepted entry appends a cloned path at
0x44690e1 and its height at row+24, with a 32-byte stride. Failure appends
the address of the path at 0x44693c9, with an eight-byte stride. A nonempty
accepted vector is returned at 0x4469481..0x4469495. No payload predicate
occurs here. Five callers are checked at 0x38c42bb, 0x38c5217, 0x38c5908,
0x3915d6d and 0x4468c51.

| Condition | Format data | Arguments |
| --- | --- | --- |
| Outer directory missing | 0x433a07 | Outer path displayed by 0x43cd590 |
| No numeric paths | 0x435937 | Original sorted string set at rsp+0xa8, formatted by 0x457dcf0 |
| No accepted rows | 0x436987 | Canonical paths at rsp+0x90 and rejected references at rsp, formatted by 0x3d9ea90 and 0x3d9e9c0 |

The set formatter emits braces and calls 0x41c6d50, which formats strings
through 0x44dbc00. The two vector formatters emit brackets, advancing
respectively by 24 and eight bytes. Their element vtables at 0x64821a0
and 0x6482240 resolve to 0x44dbc00 and 0x44dbb60. The latter dereferences
the extra pointer before reaching the same string debug function.
Directory-open failures take a fourth path at 0x4468ec4.

## The message limit

All three diagnostics in each of the three scans pass a nested argument
to a bounded Display method. [verify_limit.py](verify_limit.py) checks
the nine groups of instruction operands and follows the writer tables.
The same five-byte exhaustion marker occupies three different addresses.

| Scan | Display | Writer table | Marker |
| --- | --- | --- | --- |
| 0x4468e30 | 0x41ca900 | 0x6482698 | 0x7c7014 |
| 0x25d3f20 | 0x2600610 | 0x6433888 | 0x5f2605 |
| 0x59ffa30 | 0x582a220 | 0x64b0ec0 | 0x9365e2 |

At Display+14 the immediate is 10,000. The writer at 0x14cd3b0 consumes
bytes across writes. An oversized write backs up to a UTF-8 boundary
and exhausts the budget. The zero test at 0x41ca949 also emits `[...]`
on an exact fit. Both path lists share one budget. The listing error at
0x4468ec4 bypasses this conversion.

The storage implementation reuses
[the base formatter](../../../src/node115-base/src/limited_display.rs).
The verifier compares eleven complete bodies to the
[existing ABCI rebuilds](../RE-009-node115-abci-evm-filter-identity/README.md)
and checks all masked destinations. No duplicate registration is made.
The comparison fixture in scan.rs deliberately covers short messages only.
The integrated tests check 9,999 and 10,000 bytes, multi-byte truncation,
the second vector, retained full paths and the listing error bypass.

## Implementation and limits

The read-only implementation in `src/node115-checkpoint-discovery/src/lib.rs`
exposes `scan` and `ScanError`. For canonical unsigned heights with no
accepted marker, the two diagnostic vectors contain identical strings,
including duplicates. The error stores that sequence once. The fixture
in scan.rs separately constructs the borrowed vector. Tests cover the
empty set, quoted names, invalid UTF-8, overflow, numeric files, a marker
directory, an alias-only marker, duplicates and mixed results.

`DbHome::scan_checkpoints` exposes this boundary in `src/node115-db/src/db_home.rs`.
The latest-row helpers apply their optional payload predicates to the
returned rows and retain their existing directory-only error variants.
Listing and exact-height convenience APIs retain their empty results
on ordinary scan errors. The complete caller at 0x4468c20 converts the
scan error into the absent sentinel and compares the requested value
with row+24 at 0x4468cca. It releases skipped rows and the remaining tail.

[Records](records.json) and [rebuilt Rust bodies](rebuilt.hex) preserve
the raw comparisons. The 518-byte exact lookup matches with 448 raw equal
bytes and all 446 bytes outside 18 four-byte PC32, PLT32 and GOTPCREL fields
equal. PC32 addend 20 addresses the lazy state at +24. Other addends are
-4. The verifier checks targets, static and vtable offsets, Once location,
the direct scan call, allocator and unwind bindings. The four debug vector
and element bodies also match. Three already have registry entries, leaving
one new 23-byte Rust debug dependency and the 518-byte first-party caller.

The split call at 0x446916b reaches a 497-byte reverse search at
0x44e56d0. The rebuild matches its recursion, bcmp import, memrchr and
slice failure references and the panic location in
`library/core/src/str/pattern.rs` at line 521, column 55.

All three diagnostic branches call 0x43030c0. The independent build
uses anyhow 1.0.86 from Cargo.lock. Its message and construction bodies
match 0x43030c0 and 0x4303220. This identifies a compatible build input.
The target crate version is unresolved. The constructor selects six
pointers at 0x6484648. Four bodies match, for borrowing, boxing,
downcasting and the absent backtrace. The verifier checks the two
88-byte trait tables at 0x6484278 and 0x64845c0, their nine pointer
destinations each and the 16-byte String type identifier at 0x454c30.
Transitive code identity at those destinations remains open. Message
cleanup at 0x4230e90, object drop at 0x3f46c90 and front drop at
0x3f46d80 each rebuild six bytes short. Including the debug dependency,
this packet adds eight dependency windows covering 856 bytes.

The scan body measures 2,844 vs 2,960 bytes and the set formatter 866 vs
181. These are recorded misses. The fixture uses the existing directory
and marker predicates with independent implementations of the path helper
and directory collection. The results cover stable synthetic Unix paths.
Open-error internals, concurrent filesystem changes, large-sort equivalence,
snapshot content, transitive and linked layout identity are unresolved.
The exact lookup is outside the 21 diagnostic FDEs. No milestone changes.

## Evidence

Change types: non-ui

Test results: Linux x86-64, rustc 1.95.0, ThinLTO, overflow checks enabled,
Capstone 5.0.7. Run offline with locked dependencies available.

```sh
p=research/work-items/RE-009-node115-checkpoint-scan-errors
bash "$p/check.sh"
for crate in node115-checkpoint-discovery node115-db node115-owned-db-open/restore-copy node115-abci-checkpoint-replay-fixture; do
  cargo +1.95.0 test --offline --locked --manifest-path "src/$crate/Cargo.toml"
  cargo +1.95.0 test --offline --locked --release --manifest-path "src/$crate/Cargo.toml"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: The fixture compares diagnostics and rows against the
integrated code and exercises exact hits, misses and error conversion.
Twenty-two full FDEs decode and 1,804 one-byte mutations fail the combined
comparison and binding checks. The separate writer check rejects 1,266
one-byte mutations. The four Rust suites pass 62 tests in each profile.
The scan and the independent Rust fixture
use synthetic directories only. The captured node was never executed.

Runtime logs: [Offline builds, fixture and scoped tests](validation.txt).
