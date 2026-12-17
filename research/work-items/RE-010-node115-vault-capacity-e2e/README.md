# RE-010 #3925: do `BaseLedger::capacity`, `BaseFallback::source_rows` and `node115-quantity-source` match #115 `0x446bdd0` end to end?

- Component ID: `vaults` (issue #3925). This validates the mode-4 capacity probe that vault transfer admission
  (`0x44aec00`) and the vault withdrawal path call. Three models were checked:
  - `src/node115-vault-weight-update`: `BaseFallback::source_rows` (`amount.rs`, landed in `6ed2cd6ac`),
    `BaseLedger::capacity`, `reserve_exempt` (`lib.rs`) and `ReserveIndex::lookup`;
  - `src/node115-quantity-source`: `quantity`/`mode_four`, which `src/action-dispatch/src/accounts.rs` uses as
    `weight_ledger`;
  - `src/node115-position-integer/reserve_fold.rs` (Info API) was **not** run: it builds only inside the
    RE-012 probe harness.
- Target release and full SHA-256: Linux x86-64 node #115, `artifacts/node/115/hl-node`,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `34df2d9f5e430322b13e28308dbb9e27428a6606` (origin/main at the start). No
  reference source. Model sources at test time: `amount.rs` `7f0e550d…56d8`, `lib.rs` `8a99dd46…a4aa`
  (`node115-vault-weight-update`), `lib.rs` `ec24d96e…efecf` (`node115-quantity-source`).
- Claim status: **observation**. Expected outcomes come from interpreting #115 bytes and are compared with the
  unchanged Rust models. Owner, table and store contents are controlled memory images built by the harness, not
  captured node state.
- Scope included: 13 FDE extents run from bytes:
  - the probe `0x446bdd0` itself;
  - the base address lookup `0x4716be0`, its hasher `0x4717440`/`0x45927a0` and probe `0x3ee6740`;
  - the base lazy closure `0x44db370` and its constructor `0x44e9f40`;
  - the loop `0x3beb980`, its B-tree iterator `0x37c5ba0` and the callee `0x448b800`;
  - the exemption predicate `0x421a520`;
  - the reserve lookup `0x47171f0` and its probe `0x3ee6af0`.
- Hooked services: `memcmp`, the `Once` driver `0x5c87d50` (which runs the real closure), the reporter `0x4524e40`
  (call site recorded), and the bounds, panic and `unwrap_failed` services. The `unwrap_failed` arguments are checked.
- Excluded: callers of `0x446bdd0`, unwinding, concurrent `Once`, allocator effects (none occur; the heap is
  checked unchanged after every case), and modes 0–3 of the callee (dead from this call site).

## Reproduce

```sh
d=research/work-items/RE-010-node115-vault-capacity-e2e
python3 $d/verify.py        # ~9 s; must reproduce records.json and the vector file byte for byte
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --manifest-path src/node115-vault-weight-update/Cargo.toml
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --release --manifest-path src/node115-vault-weight-update/Cargo.toml
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --manifest-path src/node115-quantity-source/Cargo.toml
RUSTUP_TOOLCHAIN=1.95.0 cargo test --offline --locked --release --manifest-path src/node115-quantity-source/Cargo.toml
bash $d/rust_controls.sh    # output: rust-controls.log
(cd $d && sha256sum -c MANIFEST.sha256)
```

Tools: Python 3.12.3 (standard library) with `tools/x86_115.py`, and rustc/cargo 1.95.0 with no dependencies.
`verify.py` reuses the emulator classes, store builders and table probes of
`RE-010-node115-vault-indexed-amount-e2e/verify.py`. It pins that file by SHA-256 (`7fc96d8b…4202`). It checks:

- the digest;
- the 13 FDE extents;
- 3 run-from-bytes slot relocations and 7 hooked slots;
- the `unwrap` message;
- the 4 source locations behind the reporter and `unwrap` location words;
- 27 raw-byte witnesses.

It reads the eight exemption constants out of `0x421a520`'s rodata operands. It runs that predicate alone on
each constant and on all 160 single-bit neighbours of each. Then it runs 640 seeded cases, the probe-exhaustion
runs and 8 byte patches over 240 reruns each. It writes `src/node115-vault-weight-update/tests/capacity_vectors.tsv`
(1,321,346 bytes, SHA-256 `e2f0539d05030c28236d483612cf46ce1f254fc85d1fc24621c8bcd01cb318fd`). The target is
never executed.

## Evidence

The arguments at `0x446be39` were read from the bytes. The harness also asserts every one of them for all 640
cases:

| register | value | role |
|---|---|---|
| `rdi` | `rsp+0x20` | four-word out buffer |
| `rsi` | row returned by `0x4716be0(owner+0x60, key)`, else shared default `0x64fda80` | cell |
| `edx` | `0` | flag |
| `ecx` | `4` | mode |
| `r8d` | `movzx byte [owner+0x509]` | cap |
| `r9` | `owner+0x148` | parameter header (`+8` 96-byte rows, `+0x10` count) |
| `[rsp]` | owner | 7th argument; the loop forwards it to the callee as `r9`, which only modes 2/3 read |

The default's `Once` state `0x64fdaf8` is forced on a hit and on a miss alike, before the `cmovne`.

- **Flag 0.** At `0x3bebb18` the loop skips every row whose tag dword is nonzero. The skip comes before the
  `key % 10000` bounds check, the product and the divisor. 299 selected stores held skipped rows, including
  zero divisors, overflowing multipliers and out-of-range keys.
- **Mode 4.** The jump table sends mode 4 to `0x448b868`: `ecx = min(dword row+4, cap)` (unsigned 32-bit
  `cmovb`). The quotient takes the 32-bit `div` when the magnitude is below 2^32 and the 64-bit `div` otherwise.
  Only tag-0 rows reach the callee, so the tag-1 offset arm (`0x448b8b7`) and the adjusted-start report
  (`0x3bebcd3`..`0x3bebcff`) are dead from this caller.
- **After the call.**
  - Requirement word 1 `js` → `unwrap_failed`. The message is ``called `Result::unwrap()` on an `Err` value`` at
    `0x7bc44d`, location `l1/src/qtys/mod.rs:847:1`.
  - Otherwise `total - requirement` is computed. On overflow `0x446bef8` reports at `l1/src/qtys/impl_ntl.rs:70:1`
    and saturates to `i64::MIN`; the requirement is nonnegative here.
  - Then `0x421a520(key)` runs. If it is true, the withheld amount is 0 and the reserve map is never probed.
  - Otherwise `0x47171f0(owner+0xa8, key)` gives the withheld amount: `row+0x48`, or 0 on a miss.
  - Result: `max(difference, 0)`, saturating minus the withheld amount.
- **Loop reporters.** Signed reports go to `l1/src/qtys/mod.rs:834:1` and unsigned ones to `mod.rs:833:1`. The
  harness tells the requirement site (`0x3bebc7f`) from the magnitude site (`0x3bebcab`) by call site.

Case generation covers:

- query keys: an exemption constant, a one-bit neighbour of one, or random;
- 0–20 base rows and 0–40 reserve rows;
- both tables with 16–256 buckets, in plain, decoy, deep (no EMPTY in the first group) and deeper (target in the
  third triangular group) modes, plus bounds and late modes that place a corrupt same-tag bucket before or after
  the target;
- selected stores as rings, or as real B-trees of height 0–3 (42 of height 3);
- cap 0, 1–254 and 255;
- start words near `i64::MIN` for difference overflow;
- `2^62 × -2` rows that push the requirement to `2^63`.

Outcomes (`records.json`):

| outcome | cases |
|---|---|
| return | 397 |
| requirement `unwrap` | 64 |
| loop bounds stops (four partial words) | 34 |
| product panics: negative parameter word | 23 |
| product panics: multiplication overflow | 16 |
| zero divisors | 36 |
| base-table bounds failures | 42 |
| reserve-table bounds failures | 28 |

Of the 397 returns, 45 were exempt, 266 hit a reserve row and 86 missed. 71 returns carried diagnostics (`S`,
`M`, `D` and their mixes). `R` never fired on a return: a saturated requirement always ends in the `unwrap`. The
difference report fired in 22 cases (21 returns and 1 reserve-table failure).

Coverage of the bodies that ran:

- `0x446bdd0` 95/95 and `0x421a520` 66/66.
- `0x3beb980` 223/239. Unreached:
  - padding;
  - the ring null-entry exit;
  - the tag-1 offset load;
  - the adjusted-start report arm.
- `0x448b800` 55/102. Unreached:
  - modes 1, 2 and 3;
  - the tag-1 arm;
  - the row-offset report.
- `0x47171f0` 55/59 (its bounds re-check `0x47172aa` cannot fail after the probe's own check) and `0x3ee6af0`
  70/76 (its stride and position overflow panics are unreached).

Byte patches of the real code (changed outcomes out of 240 reruns each):

| patch | edit | changed |
|---|---|---|
| cap offset | `+0x509` → `+0x508` | 110 |
| mode | 4 → 1 | 109 |
| flag | 0 → 1 (`mov dl,1`) | 95 |
| reserve map | `+0xa8` → `+0xb0` | 154 |
| withheld word | `+0x48` → `+0x40` | 27 |
| divisor select | `cmovb` → `cmovae` (`max(divisor, cap)`) | 133 |
| requirement word | 1 → 2 | 52 |
| zero clamp | `cmovle` replaced by a nop | 31 |

**Probe exhaustion** (observation only; the vector file does not contain it). Three base tables held no EMPTY
control byte and no row for the query, at 32, 32 and 128 buckets. Each time the native `0x3ee6740` was still
probing after 20,000 steps:

- 1,099 group loads, revisiting the same 2, 2 and 8 group starts;
- that is 549, 549 and 137 full passes over the table.

Its stride check (`cmp r10,-0x10` at `0x3ee681c`) trips only after about 2^60 groups. `AddressIndex::find` instead panics after
one pass (2, 2 and 8 groups). The two disagree only on a table that hashbrown's load factor never produces,
because it always keeps an EMPTY byte.

## Implementation and comparison

`src/node115-vault-weight-update/tests/capacity_vectors.rs` (new; MIT) reads the vectors. Every case runs with
the stores as recorded and again with ring and tree swapped.

- **Stage A** follows `0x446be39`. It runs `AmountIndex::lookup` with a `OnceLock` primed like the native
  default, then `source_rows(params, cap, …)`. It compares:
  - the four loop words on every case where the loop returned;
  - the bounds stop with its index and partial words, the invalid product and the zero divisor;
  - the loop diagnostics in order;
  - base-table failures (index and length);
  - the readiness of the shared default afterwards. It is forced on hits too, and untouched by a base-table failure.
- **Stage B** runs `BaseLedger::capacity(key, params, cap, reserve_exempt, |k| ReserveIndex::lookup(k), …)` on
  the same rows. It compares:
  - the value;
  - `RequirementOutOfRange` and position stops;
  - reserve-table failures (index and length);
  - the complete diagnostic order, including `Difference`;
  - the exemption result, and that the reserve table is probed only for non-exempt keys and only after a
    returning loop.

  Base-table failures are outside its premise (`BTreeMap` rows) and are counted as skipped.

Result: both tests pass in debug and release. Counts over 1,280 runs (640 cases, 2 store forms):

| stage B class | runs |
|---|---|
| value, reserve hit | 532 |
| value, reserve miss | 172 |
| value, exempt | 90 |
| requirement out of range | 128 |
| position stops | 218 |
| reserve-table failures | 56 |
| skipped: base-table failure | 84 |

The crate's other 18 unit and 4 vector tests still pass. **No divergence was found, so the model is unchanged.**

`src/node115-quantity-source/tests/capacity_vectors_115.rs` (new; MIT) reads the same file. This crate treats
diagnostics as boundaries and valid tables as a premise. Its contract was checked against the native events:

- a case whose first native event is a diagnostic must stop at that row and stage. `S` → `NetOverflow`,
  `R` → `RequirementOverflow`, `M` → `MagnitudeOverflow` (each with the visitation row, skipped rows counted),
  `D` → `DifferenceOverflow`;
- every other non-table case must equal the native value or stop. `unwrap` → `RequirementSignedRange`; bounds,
  `N`, `V` and zero → `OracleIndex`, `NegativeOracle`, `ProductOverflow`, `ZeroDivisor` at the native row.

Result: 1/1 passes in debug and release:

| class | cases |
|---|---|
| exact native values | 326 |
| native stops | 97 |
| boundary stops where the native code stopped later | 76 |
| boundary stops where the native code went on to return a value | 71 |
| skipped: table premise | 70 |

The 71 cases are not mismatches under this crate's documented contract. They do mark the inputs where it
reports a stop but #115 returns a value: an overflow diagnostic in the loop, or in the difference.

`rust_controls.sh` edits temporary copies of the crates and reruns the tests. All 19 mutants are detected, and
both unmodified copies pass (`rust-controls.log`):

- `node115-vault-weight-update`:
  - tag skip on the low byte only;
  - skip disabled;
  - uncapped divisor;
  - cap as maximum;
  - requirement accumulating the magnitude;
  - default forced only on a miss;
  - linear group probe;
  - unchecked requirement conversion;
  - difference saturating upward;
  - exemption ignored;
  - reserve probed before the exemption;
  - no zero clamp;
  - one exemption byte changed.
- `node115-quantity-source`:
  - low-byte tag skip;
  - mode 1 instead of 4;
  - modulus 1000;
  - special list ignored;
  - no zero clamp;
  - masked requirement conversion.

## Results and limitations

- Agreement:
  - stage A, 1,280/1,280 runs: 598 cases whose lookup returned (1,196 runs) and 42 base-table failures (84 runs);
  - stage B, 1,196/1,196 runs inside its premise;
  - `quantity`, 570/570 cases inside its premise.
- Not covered:
  - `reserve_fold::quantity` (Info API), which needs that packet's probe build;
  - callers of `0x446bdd0` (`0x44aec00` admission, the withdrawal path at `0x2c40887`/`0x2c41138`);
  - concurrent or poisoned `Once`;
  - 38 instructions of `0x37c5ba0` that have not been attributed.
- Model gaps:
  - `BaseLedger::capacity` does not model the shared lazy default. A miss contributes 0 exactly as the
    pristine default does, but the default's initialization is not represented there. Stage A covers it
    through `AmountIndex`.
  - The quantity-source boundary behaviour (71 cases above) is inherited by `action-dispatch`'s `weight_ledger`.
    A consumer that turns these stops into errors differs from #115 on overflow inputs.
- No progress gate is requested.
- Next question: does the Info API's `reserve_fold::quantity` agree with these vectors (build it with the RE-012
  probe harness), and do the admission caller `0x44aec00` and the withdrawal caller at `0x2c40887` pass the same
  owner (`+0x509` cap, `+0xa8` reserves)?
