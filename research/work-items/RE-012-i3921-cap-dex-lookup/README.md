# RE-012 #3921 #11361 · Capped markets and failed DEX lookups

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [set builder](../RE-012-info-capped-markets-115/) operates on one
DEX. The snapshot handler at `5e09e34247a06be993baef4bfcd5468daff1801d`
filtered by name alone and returned an empty array for a missing DEX.
The engine returned its missing-state message. Neither result agreed
with the [slot 31 replay](observations.log).

The replay extends the [DEX reader experiment](../RE-012-i11361-dex-refusals/)
in memory, using its synthetic typed frame, empty market rows, fixed clock,
uncontended lock and reference counts. It adds the cap arm and the checked
`lock xadd` site at 0x2a4f0da. It reads the ELF as data. It does not start
a node or connect to any service. The tests of the reconstructed engine
use only a local loopback listener in a temporary directory.

* Slot 31 starts at 0x2976211. Poll 0x2968e70 compares the name length
  in bytes against 101 at 0x2968eb4. Longer than 100 bytes yields 0x158
  before any lookup. A 100-byte miss reaches 0x446af70 and yields 0x156.
* The two calls in 0x2a4ea20 at 0x2a4eb83 and 0x2a4ed10 use the same
  registry lookup slot. Only exact names succeed. ALL_DEXS is an ordinary
  name here. ABC succeeds only in the second registry.
* At 0x2975315 the success discriminant is 0x1a2. Success produces
  service tag 0x22 and a 200 array. The branch at 0x297531c takes failures
  to 0x29754bf, service tag 0x39 and reply tag 4. All 15 failures returned
  500 with JSON `null`. Moving the length bound by one changes the lookup
  result. Changing the status immediate changes only the expected status
  in the response comparison.

The snapshot still uses prefixed names for nonempty sets. In hl-node
only Main is registered and its live cap calculation remains open.
This experiment establishes lookup and refusal behavior on empty markets.
It does not recover populated market state, claim matching bytes or
change an acceptance gate.

## Offline checks

[Logs](offline.log) include the two original failures, then results after
syncing to `89acc84fd6456d9e2c9f818745c6e536d984332e`. A separate clearinghouse
position test failed on that revision after the DEX filtering change.
Run from the repository root with the dependencies cached.

    p=research/work-items/RE-012-i3921-cap-dex-lookup
    python3 -B "$p/replay.py" | cmp - "$p/observations.log"
    cargo +1.95.0 test --offline --locked --manifest-path src/info-api/Cargo.toml --test perps_at_oi_cap_dex_115 --test dex_refusal_115
    cargo +1.95.0 test --offline --locked --manifest-path src/hl-node/Cargo.toml --test wired_info_routes --test info_dex_defaults_115 --test active_asset_data_unknown_coin_115
