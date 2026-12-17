# RE-012 #11361 · Native staking precision and delegation order

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b63d78672951b554b8b8351e228a617755ccd626` includes the
[delegations route and seven vectors](../RE-012-i3929-delegations-reply/).
This change keeps that route and corrects the binary64 unit shared with
[delegatorSummary](../RE-012-i3929-delegator-live-amounts/).
The captured ELF was read as data. Only reconstructed code ran on synthetic
ledger state with loopback requests.

## Precision failure

The first and subsequent rows load the token precision byte at
`0x236478a` and `0x2364b49`. This indexes `0x7cab68` with an eight-byte
stride. Every one of the 256 binary64 values agrees with multiplying by
ten once per decimal place, starting at 1.0. The first 25 agree with the
previous parsed decimal too. At index 25, `0x7cac30` holds
`0x1.08b2a2c280290p+83`. Parsing `1e25` instead produces
`0x1.08b2a2c280291p+83`.

This difference reaches the wire. Dividing 500,000,000,000,000 wei by the
native unit rounds to `"0.0000000001"` at ten decimal places. The existing
HTTP handler returned `"0.0"` on the base. Both staking queries now use the
verified recurrence. The [shared decimal writer](../RE-015-node115-delegator-summary-json/)
retains its existing precision and trimming. No token registration rule
or HTTP schema changed.

## Static trace

[Selected instructions and full FDE hashes](observations.txt) use linked
virtual addresses. The replay decodes 28 complete FDEs without masks.

* Request 26, [delegations](../RE-001-node115-integration-20261217/info-query-links/routes.tsv),
  selects `0x297695f`. Two vtable slots and `0x29d17a0` lead to
  `0x2a37dc0`. Both reader calls reach `0x2b7c2b0`. A missing native
  token or absent user selects the empty vector at `0x2b7c405`. The map
  at +0x19e8 equals the summary path's staking offset +0x18f8 plus +0xf0.
* The outer 56-byte user search is distinct from validator order. For
  validators, the [staking update](../RE-008-node115-staking-delegation/)
  goes from `0x422171d` into `0x3cc7c40`. It selects `0x45523a0` for
  the 48-byte ring. Its binary search compares 20 bytes through `memcmp`
  and discards the upper half when a stored key is greater. The tree path
  compares 20-byte keys at +0x110 and advances while the query is greater.
  This supports ascending unsigned byte order for valid maps.
* The collector `0x23646e0` consumes both logical ring spans in order.
  The tree iterator `0x23876e0` descends left, advances slots, ascends
  through parents and returns key and value pointers at +0x110 and +8
  with 20- and 24-byte strides. The source ledger already uses ordered
  20-byte keys. The 65-validator fixture crosses the 64-row boundary
  and distinguishes the final address byte across 0x7f and 0x80.
* The first and subsequent rows convert the packed date to days relative
  to 719163, add seconds after multiplying by 86400, then form whole
  milliseconds with truncated nanoseconds and clamp nonpositive values
  to zero. Both divide the unsigned amount by the same native unit.
  Ready tag 29 selects `0x2f00db4`. The list writer advances 40 bytes
  per entry. The row writer emits a lowercase validator address, a quoted
  amount, and an unsigned lock timestamp, in that order.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12, Capstone
5.0.7 and rustc 1.95.0. For the before check apply only the new Rust test
to the base and run the `delegations` test. [Selected output](offline.log)
includes the original failing comparison, the precision correction, and
the retained upstream cases.

```sh
p=research/work-items/RE-012-i11361-delegations
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" | diff -u "$p/observations.txt" -
CARGO_BUILD_JOBS=3 CARGO_PROFILE_TEST_DEBUG=0 cargo +1.95.0 test --offline --locked \
  --manifest-path src/hl-node/Cargo.toml --test delegations --test info_state \
  --test info_request --test staking_actions --test offline_server_and_state_api --no-fail-fast
```

The precision-25 fixture probes the addressable table. Admission of such
a token in production is unknown. The local engine identifies HYPE by
name. This trace assumes valid map and timestamp inputs. It does not
establish malformed-state behavior, full Info API equivalence or any
milestone change.
