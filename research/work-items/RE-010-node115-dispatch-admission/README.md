# RE-010 · Which user and assets reach the node #115 handler checks?

Component `action-dispatch` at repository base
`043140db1f03cf49f10d462436a5f385ad28abb3`.
The sole target is Linux x86-64 `artifacts/node/115/hl-node`, 105,896,032 bytes,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses are linked VAs. The target was read as data only. No key,
chain, public-network or captured-process operation was used.

## Reproduce

Run from the repository root with Python 3.14.10, Capstone 5.0.7,
rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0 and the locked
offline dependency cache. Use two fresh build directories.

```sh
e=research/work-items/RE-010-node115-dispatch-admission
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
mkdir -p "$d"
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=4 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
export PYTHONDONTWRITEBYTECODE=1
python3 "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
python3 research/work-items/RE-010-node115-action-dispatch-closure/verify.py --self-test
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --all-targets -- -D warnings
CARGO_BUILD_JOBS=3 cargo test --offline --locked --manifest-path src/exchange/Cargo.toml
CARGO_BUILD_JOBS=3 cargo test --offline --locked --manifest-path src/hl-node/Cargo.toml --test e2e_node_runtime
python3 -m unittest tests.test_action_dispatch_closure_115 tests.test_action_dispatch_callsite_graph_115 \
  tests.test_action_dispatch_shared_admission_115 tests.test_action_dispatch_logic_byte_matches_115 \
  tests.test_action_prior_key_wrapper_115 tests.test_action_tag_tables_115 tests.test_action_router_115 \
  tests.test_action_timed_router_115 tests.test_node115_builder_approval tests.test_action_dispatch_switches_115 -v
(cd "$e" && sha256sum -c MANIFEST.sha256)
```

The Rust integration tests use rebuilt local code, including loopback sockets in
the node tests. Logs retain the test outcomes with the checkout prefix removed.
The exchange and node logs begin at the first test executable. Compiler warnings
from dependencies in those two builds are outside those excerpts. The small
before/after logs record the failing then passing prior-key regression, using
`cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml prior_key_wrapper`
with the new assertions around the original and corrected wrapper respectively.

## Observations

The [scope record](../RE-010-node115-action-dispatch-closure/records.json)
gives 105 disjoint FDEs and 138,081 bytes. This investigation decodes all 92
central entry FDEs (116,432 bytes) to their unwind ends. [calls.tsv](calls.tsv)
retains the entry body digests, instruction sites, indirect slots, resolved
dynamic references and last write to the fifth check argument. Calls through
registers remain explicit. The first three calls in address order in each
body are the override lookup, keyed hash and index probe. Control flow can
skip the last two. All entries contain both shared checks in order. Of the 92,
83 clear the reducing flag, four set it, and five derive it from the action.
The four constant-true entries omit the prior-key root load and 0x120 store.

For all ten 1,087-byte clones the successful override reaches the same
restriction lookup as the alias path. At index 1 the jump at `0x2c05cb1`
targets `0x2c05d7f`, which stores the resolved key. The very next instruction
at `0x2c05d84` reads the root at exchange +0xb78. Either original or resolved
key can reject the action before either shared check. This corrects the
previous Rust bypass and the node integration expectation. The earlier
[wrapper packet](../action-dispatch-prior-key-wrapper-115/) remains intact.

[sites.tsv](sites.tsv) records raw operands, file offsets and selected calls.
The maps below are inferences from the observed field accesses.

* At `0x2a8ab70` a ring or tree at +0xa18 resolves the original key and
  optionally its first target. Ring rows have stride 0xd0 and a target at
  +0xb8. Tree values have stride 0xb8 and a target at +0xa0. The second miss
  keeps the first target. The indexed fallback has 48-byte rows, key at +8,
  target at +0x1c, and a probe from the low hash bits with the high seven
  bits as control. The hash consumes exactly 20 bytes.
* At `0x2bdb5b0` and `0x36c30f0` the selector and classifier follow MultiSig
  at tag +0x20. Orders use stride 0x38 with asset +0x20 and flag +0x36.
  Modifications use stride 0x50 with asset +0x38 and flag +0x4e. The batch
  predicate discards an excessive-length error and returns true. Selection
  then rejects more than 10,000 elements with 0x158. The order selector
  does not apply this limit.
* The comparator table at `0x5ed0dc` and check tables at `0x60a730` and
  `0x60a744` distinguish DEX, market, token, outcome and explicit class.
  Market words 0 and 1 denote perp and spot. The first check at `0x2c202b0`
  rejects frozen users with 0x16e. Pair helper `0x3c48920` short-circuits
  the second token on a hit. The second check at `0x2c206b0` consumes keys
  in sorted order. DEX helper `0x4527670` distinguishes missing approval
  (0x19d) and a non-reducing request against a restricted approval (0x120).
  A conflict among keys returns 0x19f before the user lookup. Unclassified
  tokens contribute no class. Zero and the addresses in `0x4200710` skip
  the final lookup. A missing ordinary user returns 0x36. Byte +0x3d of a
  row from +0x968 changes from 2 to the inferred class or conflicts at 0x1a0.
* `0x446ad60` reserves the exact bytes of “spot” and `0x446af70` selects
  the first DEX for an empty name. Two transfer names resolve before the
  send-disable check in `0x2c36940`. For arm 75 the token resolves first.
  The 18 HIP-3 destinations come from the relative table at `0x5fe5ac`.
* Central arms 54 and 70 converge at `0x2c69040`. This is distinct from
  the gate reached by the separate switch in
  [RE-010-builder-approval-115](../RE-010-builder-approval-115/).
  Nonzero fees require a signed summary greater than 99,999,999. Zero skips
  that check and reaches the same approval writer at `0x3c1a510`. The user
  form uses `0x421e240`, which checks the percent suffix, invokes
  `0x43099f0`, multiplies by 1,000, rejects nonzero fractional words, and
  requires a nonnegative result strictly below i64::MAX. The linked
  rust_decimal 1.36.0 roots include from_str_exact, base2_to_decimal,
  mul_impl and fract. Failed decimal parses go through the binary64 parser.
* Original users reach registration, display name, assignment and claim
  paths after effective-user admission. The referral cores share +0x7d8.
  Arm 23 tests the original key in the tree at +0xdb8 and returns 0x2c on
  a miss. A hit passes the 12 clock bytes and 21 status bytes to the map at
  +0x3988. Overlapping payload loads begin at `0x2c14901` and `0x2c1490c`.
  The insertion helper at `0x2dbf9f0` also replaces an existing 36-byte
  value. The logical state omits the three trailing padding bytes.

## Implementation and comparison

`src/action-dispatch/src/` contains the independent implementations in
`admission.rs`, `aliases.rs`, `classifier.rs`, `checks.rs`, `selection.rs`
and `accounts.rs`. The typed classifier uses the companion
[dispatch switch](../RE-010-node115-dispatch-switches/). The borrowed view
reads already-decoded tag-relative bytes, with explicit slices for referenced
data. Invalid references and malformed row counts fail locally. Native map
and vector invariants are assumed for the projected exchange state.
`tests/handler_admission.rs` in the crate checks both tables, all 1,100
hash20 vectors from [fees-ledger-maps-115](../fees-ledger-maps-115/vectors.tsv),
the 30 [address iterator cases](../RE-021-scaled-precompile-route-115/iterator-cases.json),
range edges, collision chains, failures, state changes and nested actions.
The dependency updates in the three Cargo lockfiles cover rust_decimal and
the existing day-count converter used for packed referral timestamps.

The verifier builds the three local roots twice with rustc 1.95.0, edition
2021, optimized with overflow checks and `--crate-type=lib --emit=obj`.
The separate indexmap probe comes from two builds of the prior locked
ThinLTO harness. Only its indexmap section is reused here. It supplies no
evidence for the harness's substitute hasher. `hasher.rs` exercises the
standard writer with two input widths to keep the shared slice path.
`native.rs` is a layout experiment separate from the owned maps.
`typed.rs` uses a 240-byte action carrier and the 0..133 vote niche.
[rebuilt.hex](rebuilt.hex) contains whole Rust function bodies in
[records.json](records.json) order. Only actual four-byte signed PC-relative
ELF fields are masked for equal extents. Unequal extents remain unaligned.

| Root | Target VA | Target bytes | Rust bytes | Raw equal | Outside relocation fields |
| --- | --- | ---: | ---: | ---: | ---: |
| VecDeque search | 0x24cd450 | 477 | 477 | 457 | 457/457 |
| Override | 0x2a8ab70 | 741 | 728 | — | — |
| Freeze check | 0x2c202b0 | 1,019 | 953 | — | — |
| Classifier | 0x36c30f0 | 133 | 138 | — | — |
| Freeze pair | 0x3c48920 | 529 | 529 | 466 | 466/505 |
| IndexMap probe | 0x3ed25b0 | 290 | 290 | 258 | 258/258 |
| Batch predicate | 0x41d5cb0 | 91 | 61 | — | — |
| Hasher write | 0x45927a0 | 471 | 471 | 471 | 471/471 |
| Address hash | 0x4717440 | 363 | 363 | 359 | 359/359 |

All 92 classifier table entries resolve to matching function-relative
offsets in the rebuilt object. The order loop still differs in the body.
The 363-byte hash's only relocation resolves to the raw-equal write helper.
All five ring lookup slots resolve to memcmp. The index probe contains four
data references and four panic calls. Their linked operands are recorded,
with source-location data and panic bodies outside this comparison.
[bindings.tsv](bindings.tsv) decodes the 265 relocation fields of the
[19 previous handler roots](../RE-010-node115-action-dispatch-logic-byte-matches/).
The 21 negative controls include changing a displacement while retaining a
positive masked comparison. The destination check rejects that mutation.

The registry adds three shared dependency windows (1,130 bytes) and the
three in-scope unequal extents. The writer already has a registered candidate.
The other two helper experiments are retained as negative results. The
dependency counts in the two census tests change with the registry.
No additional first-party aligned bytes are claimed by this packet.

## Remaining work

No gate is requested. These results do not establish identity of the 105
FDEs. The handler continuation still owns downstream actions. The reward
writer yields pending credits and does not settle them. Token name mapping,
builder summaries, signer membership, transfer classes and some deployment
lookups are supplied state or external operations. Logical failures preserve
the observed codes and selected payloads only. Raw exchange layout, error
allocation and cleanup, helper identity, linked data, unwinding and the full
ELF remain open. No runtime equivalence, hosted CI or container result is
claimed. The next question is whether the by-value key copies and borrowed
B-tree iteration can reproduce the remaining override and freeze bodies.
