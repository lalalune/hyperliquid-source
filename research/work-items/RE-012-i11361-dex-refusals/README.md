# RE-012 · #11361 · Four DEX refusals through the #115 HTTP handler

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and replay dependencies at `f00aaa6bfb03b4c52d03ea4b3193ee0ce6fe956c`.
The [earlier replies](../RE-012-i11361-refused-writer-replies/) left the wire
body of a failed DEX lookup open. What reaches HTTP for the two order queries,
`perpDexLimits` and `perpDexStatus`?

## Observations

[verify.py](verify.py) interprets #115 bytes from `0x2e3fff0`, with the typed
request in the handler's frame, to `0x2e40b15`, immediately after response
conversion. Addresses are ELF virtual addresses. There are no comparison
masks. [observations.txt](observations.txt) records instruction bytes, FDE
bounds, alternate registries and negative controls. [vectors.tsv](vectors.tsv)
records the inputs and actual Main-only results. The JSON in the first column
encodes the typed input for the Rust decoder. The #115 slice starts after
JSON decoding.

The call at `0x2e4021a` polls `0x29738e0` via `0x6441e80 + 24`. Request
descriptors at `0x643a9e0` name the four slots. Each service arm polls to
Ready and tests its result against `0x1a2`.

| Slot | Request | Byte length check | Jump on error | Success tag |
| --- | --- | --- | --- | --- |
| 9 | `openOrders` | `0x297aeac` | `0x2974ce0` | `0x0c` |
| 11 | `frontendOpenOrders` | `0x2a3dafb` | `0x297519d` | `0x0e` |
| 32 | `perpDexLimits` | `0x2968854` | `0x29754a8` | `0x26` |
| 38 | `perpDexStatus` | `0x2968b84` | `0x29753af` | `0x28` |

* A 100-byte miss reaches `0x446af70` and returns `0x156`. At 101 bytes
  the guard returns `0x158` without a lookup, including for UTF-8 input.
  Both tags reach `0x29754bf`, `0x29754f8` and `0x2975c0c`. The service
  returns tag `0x39` with the error at +16.
* `0x2e403ee` distinguishes that result from success. On error `0x2e4072b`
  supplies reply tag 4. `0x2e40835` selects 500 and `0x2b92590` calls
  `0x2e4a270`. All 34 Main-only refusals produce `application/json` and the
  four bytes `null`. The six successes use `0x2f00c30` and reply tag 3.
* Only the order collector bypasses lookup on the eight bytes `ALL_DEXS`
  at `0x2b7c502`. Those two requests and the empty-name order requests
  produce `200 []`. Main limits return `200 null`. Main status reads -122
  and returns `200 {"totalNetDeposit":"-0.000122"}`.
* With another row called `ABC`, all four requests accept `ABC` and reject
  `abc`. With no rows all four reject `ABC`. The empty-name query on a
  zero-row registry was excluded. It has a separate edge at `0x446aff3`.

## Interpretation and scope

The local exchange registers only Main. A market name like `ABC` cannot
select another DEX. `http_server/refused_writers.rs` routes these refusals
to the existing 500 `null` reply and keeps the order-only exception.
Missing local state for Main continues to use the local error. The unit
test reads the 40 vectors directly, sets the market and signed aggregate,
and compares status, body and the state root before and after the queries.
`tests/perp_orders.rs` also checks the changed refusal with resting orders.

The replay uses the existing [interpreter extension](../RE-015-i3921-token-annotation-115/)
and [registry model](../RE-015-i3921-dex-refusal-115/). It seeds a fresh
poll with a fixed clock, uncontended lock, synthetic reference counts,
zeroed unused state, empty order books and one synthetic user. It models
allocation, memory operations, `bcmp` and clock reads. No query, service,
selector or response builder is stubbed. The packet decodes the two
`movhpd` and `movlpd` stores at `0x297bb09` and `0x297bb15` locally,
checking all six bytes of each before storing the selected lane.

Controls change one operand in the interpreter's read overlay per run.
Moving each bound from 101 to 102 admits a 101-byte name to lookup.
Changing one byte of the alias makes both order queries refuse it.
Changing the status immediate produces 501. Two independently compiled
Rust controls remove the order exception or the limits check. Both fail
the same test that passes after restoration.

This establishes only the first ready poll on the modeled inputs. It
leaves live synchronization, other timing paths, parsing in the original
handler, nonempty book contents, HIP-3 integration and machine equivalence
open. A next comparison would provide registered non-Main rows from a
validated checkpoint. No progress or coverage gate changes.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, Rust 1.95.0. The
[offline log](offline.log) includes the baseline failure and final checks.
The captured program was never executed. No socket or chain was used.
The loopback integration test was compiled only.

```sh
set -eu
p=research/work-items/RE-012-i11361-dex-refusals
mkdir -p work/dex-refusals
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" >work/dex-refusals/vectors.tsv 2>work/dex-refusals/observations.txt
diff -u "$p/vectors.tsv" work/dex-refusals/vectors.tsv
diff -u "$p/observations.txt" work/dex-refusals/observations.txt
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --lib -- --exact \
  http_server::refused_writers::dex_replies_match_the_node_115_handler \
  http_server::perp_dex_limits_tests::perp_dex_limits_distinguishes_main_from_a_failed_lookup \
  http_server::perp_dexs_tests::perp_dexs_matches_the_configured_exchange_and_never_counts_markets
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test info_request -- --exact \
  each_type_needs_the_members_that_node_115_needs a_refused_body_is_data_or_syntax \
  the_members_of_a_snapshot_request_are_read_too
cargo +1.95.0 test --locked --offline --manifest-path src/hl-node/Cargo.toml --test perp_orders --no-run
```
