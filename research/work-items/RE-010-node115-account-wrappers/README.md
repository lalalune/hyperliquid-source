# RE-010 · Account wrappers, staking and request weight

Component `action-dispatch`, base `043140db1f03cf49f10d462436a5f385ad28abb3`.
The only target is the Linux x86-64 #115 ELF at `artifacts/node/115/hl-node`,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The target was parsed as data. All execution here is of independently built
probes and local crate tests.

## Findings

The 28th zero-based handler at 0x2c0... calls 0x2ceb570. In that sink, a
hit after the search at 0x2ceb679 reaches error 0x1c before the sends flag
at +0x42ac can yield 0x108. The key is the original sender. The B-tree
at +0x648 is searched by 20-byte key. At 0x2ceb798 a hit with bit zero set
yields 0x147, otherwise the key is removed through 0x243f0e0. A miss
without a request to opt out yields 0x148, otherwise 0x26dc590 inserts.
For a missing root the compare at 0x2ceb7c5 uses the full byte against one.
A miss in a populated tree uses bit zero at 0x2ceb81f. The state interpretation
is the existing spot dusting opt-out set. See `dust.tsv` for addresses,
file offsets and bytes, and `records.json` for the full sink digest.
`src/action-dispatch/src/selection.rs` and
`src/action-dispatch/tests/handler_admission.rs` exercise the state change,
error precedence, original caller, repeated requests and malformed flag.

## Amount checks and state changes

The three amount entries test the unsigned bound 0x0ccccccccccccccc. A
failure returns 0x154 with the rejected input word. The associated code is
in `src/action-dispatch/src/{accounts,selection}.rs`. The tests in
`src/action-dispatch/tests/handler_admission.rs` exercise the full paths
through effective-user admission with original-user writes. `amounts.py`
checks 17 complete FDE digests, selected instruction bytes, 11 linked slots
and the 16 prices read through the signed table at 0x602d1c. All offsets
below are hexadecimal. Action offsets include the eight-byte tag.

* **34, TokenDelegate.** The wrapper reads an amount at +28, a validator
  at +38 and a byte at +4d. It passes a local copy of the validator and the
  original user to 0x2c68bb0. That entry checks native-token presence
  (0x10a) and nonzero amount (0x33), then distinguishes mode 0, mode 1
  and other bytes. The implementation calls the existing
  [delegation code](../RE-008-node115-staking-delegation/README.md).
  It preserves the separate raw-mode paths and lock payloads. Time uses
  the normalized day, second and nanosecond projection of the staking crate.
* **61, CWithdraw.** The amount at +28 is passed by value. At 0x2c697a0
  missing native token and zero amount give 0x10a and 0x31. The collector
  at 0x235a050 is given sentinel 4, so no category gets a one-unit increment.
  The input counts in `HandlerContext` are the projected outputs of
  0x2c58c70 for the original caller. The four price products are checked
  individually (0xc5), then the loop at 0x2c698d0 saturates their sum.
  The sum goes in r9 at 0x2c69a9f. The callee stores r9 at stack +20,
  checks and clears an expired lock, then adds this sum to the requested
  amount at 0x3c3bd83. This resolves the caller-specific meaning of
  the operand left ambiguous in the
  [queue packet](../RE-008-node115-staking-withdrawal-queue/README.md).
  Pending wei is a separate input read by 0x3c3bf50 from +268. That helper
  combines liquid and delegated stake and subtracts pending wei with a
  zero floor. A failed delegation sum contributes zero. Overflow of liquid
  plus delegated stake yields no value, interpreted here as zero. Insufficient
  active stake gives 0x142 before the count check. The existing enqueue
  model then checks the five-entry cap and available liquid stake. Both
  paths share the same liquid and pending records with delegation.
* **66, ReserveRequestWeight.** The input at +8 precedes the optional
  beneficiary at +10. A zero tag selects the caller. Any nonzero byte
  selects the following 20 bytes. The first DEX is required. The +968
  user lookup must find the beneficiary (0x36) before multiplication by
  500. Unsigned multiplication overflow writes just 0x154 at 0x2c69ce5.
  A product at or above the bound also stores that product as the error
  payload. [Quantity](../RE-001-node115-quantity-source/README.md) for
  the original caller is checked against the charge (0x35). Debit at
  0x447dd5f..0x447dd6d updates the signed account base at +48, with
  saturation on the diagnostic branch. The intermediate call through
  0x64e7918 passes DEX 0, zero, the charge, and exchange +7d8. The
  continuation receives `DistributeWeightFee` at that boundary. On normal
  return the beneficiary's +28 counter receives a saturating addition of
  the weight, independent of the fee. The callback result is opaque.
  Distribution inside 0x4479590 and secondary index maintenance in the
  debit are still open. The model stores balances and counters only.

The staking and quantity crates are real path dependencies. Field
projections still require external state for category counts, DEX 0,
the native-token flag, user tables and the action clock. Missing or
invalid model inputs use explicit errors. Diagnostic emission, drop
behavior and unwinding are outside the semantic tests.

## Wrapper comparison

The single compilation in `main.rs` adapts the adjacent MIT logic experiment
and the single-key packet's fallible conversion. It replaces the placeholder
hash with SipHash-1-3 for the single 20-byte user write, validated separately
on all 1,100 hash20 rows of `fees-ledger-maps-115/vectors.tsv`. The probe's
other input sizes are outside scope. Rebuilding with two separate dependency
builds produced identical outer function bytes and relocation records.

| Comparison | Complete FDEs qualified | Target bytes | Raw equal | Relocation fields | Equal outside fields |
| --- | ---: | ---: | ---: | ---: | ---: |
| Combined successes | 39 | 44,906 | 42,714 | 582 | 42,578 / 42,578 |
| CWithdraw, arm 61 | 0 | 1,147 | 1,082 | 14 | 1,077 / 1,091 |
| OutcomeDeploy, arm 90 | 0 | 1,233 | 1,164 | 17 | 1,160 / 1,165 |

Each relocation covers exactly four bytes from the ET_REL records.
The verifier checks the corresponding instruction, kind, addend, linked
address and helper or sink, including the two 139-byte cleanup clones.
It checks opcode corruption and a changed masked call separately for each
qualified arm. `rebuilt.hex` is one body per root in comparison order.
The offsets in `records.json` refer to their concatenation. Arm 90 retains
a differing branch and error-tag store at offsets 1080 through 1084.
Arm 61 differs in the r12/rbx register assignments in the first search
loop. Its 14 differing bytes are retained. No extra bytes were masked. The original experiment without the conversion
left two stack-size immediates different in each of eleven cases.
`first-try.patch` reconstructs that earlier source from the combined version.
`negative.json` and `negative.hex` retain its raw comparison and bodies.

Of the 39 qualified intervals, 37 overlap the logic, empty-key, single-key and asset-and-vault
packets. Only 34 and 66 are added here, covering 2,327 new bytes.
They match 2,221 raw bytes and all 2,215 bytes outside the 28 fields. Matching these wrappers cannot
establish the behavior of their opaque call boundaries, the entire action or
exchange layouts, linked helper identity or whole-component identity.
The entry points use projections and stand-in callees, including the checks,
override lookup and inner handlers. Only the address-hash test in this
comparison program runs. The production handler tests exercise separate
Rust implementations.

## Reproduction

Run from the repository root with rustc and Cargo 1.95.0, Python 3.14.10,
Capstone 5.0.7, GNU patch and the locked offline dependencies. The script
uses the ELF reader from the dispatch-admission packet. It records the actual
relocations with ThinLTO, 16 codegen units, optimization and overflow checks.

```sh
e=research/work-items/RE-010-node115-account-wrappers
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
mkdir -p "$d"
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=4 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
PYTHONDONTWRITEBYTECODE=1 python3 "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
PYTHONDONTWRITEBYTECODE=1 python3 "$e/amounts.py"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-staking/Cargo.toml
cargo test --offline --locked --manifest-path src/node115-quantity-source/Cargo.toml
cargo test --offline --locked --manifest-path src/exchange/Cargo.toml
cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime -- --test-threads=1
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

The logs cover 38 debug and 38 release dispatch tests, lint, 44 staking
tests, nine quantity tests, 32 exchange
tests and 10 local integration tests on a rebuilt node with loopback
networking. The latter used a private temporary directory on /dev/shm.
Local path prefixes have been removed. Earlier node timeout evidence is
retained in the claim-settlement packet.
