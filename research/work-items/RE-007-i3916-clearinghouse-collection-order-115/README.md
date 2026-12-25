# RE-007 #3916 · Several entries in the lists and maps of `Clearinghouse` through #115's reader and writer: order and repeated keys

- Component ID: risk (Clearinghouse state). Follow-up to
  [clearinghouse-elements](../RE-007-i3916-clearinghouse-elements-115/)
  (merged PR #19325), which gave each list and map one entry and left
  "order, repeated keys" as not run.
- Target release and full SHA-256: Linux x86-64 node #115,
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source commit / reference commit: `2974a6ba37` (main of 2026-12-25).
- Claim status: observation for the #115 bytes and the interpreted inputs.
  The Python model is validated against those inputs only. No function
  body is claimed equal and nothing in `src/` changes.
- Scope included: the reader `0x1beb080` and the writer `0x4481380` on what
  it returns, with 16 functions entered on these inputs that the earlier
  packets of this series do not list (10,564 bytes; listed with their ends
  in `verify.py`). Twenty of the 25 lists and maps. Excluded: the five of
  `user_states` (four are in user-states-round-trip; for
  `open_order_tracker.user_to_data` only exploratory runs exist, which are
  not in a packet), `Hip3`, more than seven
  entries, entries that differ in anything but the key. The binary was
  parsed and interpreted, never executed.

## Prior work on main

| Packet | What it has | What this packet adds |
|---|---|---|
| [user-states-round-trip](../RE-007-i3916-user-states-round-trip-115/) | order and repeats for `user_to_state`, `users_with_positions`, `asset_to_oi_szi` and `ar` | twenty collections outside `user_states` |
| [margin-table-snapshot-load](../RE-007-node115-margin-table-snapshot-load/) | `0x2da0cd0` sorts (id, table) pairs by id, returns the error tag when two neighbours are equal (`0x2da0d1b`), and the readers report it as `duplicate key`; run on 8 id lists | nothing new for this builder: it is met from the whole reader and its known test gets a control. The same loop is found in four more builders |
| [foundation-map-json](../RE-001-foundation-map-json/), [oracle-trackers-27f7890](../RE-001-node115-oracle-trackers-27f7890/) | `0x2da3b70` and `0x2d9f270` appear as call targets | run with entries; the loop of `0x2da3b70` read and mutated |
| clearinghouse-elements | the entry of each collection, the oracle key's variants `s` and `p` | several entries |

Not found on main: the builders `0x2d9b480`, `0x2daae00`, `0x2da6060`,
`0x2d9ed80` (searched by address in the READMEs), and an order of the
oracle key's variants (19 READMEs name `ReferenceOracleKey`; none with an
order).

## Reproduce

```sh
python3 -B research/work-items/RE-007-i3916-clearinghouse-collection-order-115/verify.py \
  | diff -u research/work-items/RE-007-i3916-clearinghouse-collection-order-115/offline.log -
python3 tests/test_clearinghouse_collection_order_115.py
```

Needs Python 3; no network. About half a minute.

## Method

Each collection gets the entry of clearinghouse-elements several times
over, with different keys. Four inputs per collection:

| Group | Input | Expectation of the model |
|---|---|---|
| `order` | five keys (seven for the oracle key) in an order that is neither theirs nor its reverse | a map or set comes back by key, a list as given |
| `order` | the same the other way round | the same bytes for a map or set |
| `twice` | one key twice, next to itself | a map refuses, a set keeps one, a list keeps both |
| `twice` | one key twice with another between | the same |

Every written result is read again, with names and without.

## What #115 does

- 16 maps come back by key whatever order was given, and refuse a key
  given twice with `duplicate key`: `meta.marginTableIdToMarginTable`,
  `oracle.ror.ktm`, `utl`, `roc.kto`, `oracle.msoe.e`, `lmpe`, `psro`,
  `pmpo`, `pmep`, `mpcg`, `daily_exchange_scaled_and_raw_vlms`,
  `override_max_signed_distances_from_oracle`, `isolated_external`,
  `isolated_oracle`, `moh.Main.asset_to_recent_oi`,
  `override_max_oi_per_second`.
- 2 sets come back by key and keep a repeated key once, without an error:
  `halted_assets`, `moh.Main.assets_at_open_interest_cap`.
- 2 lists come back as given and keep a repeated entry twice:
  `meta.universe`, `oracle.pxs2`.
- Order of keys: numbers by value, addresses by their bytes, dates by date.
  The oracle key of `ktm`, `kto` and `mpcg`: `s` before `p`; within `s`,
  `usdtUsdcPx` before `nativePx`; within `p` (an asset and one of `Spot`,
  `Mark`, `ExternalPerp`), by asset and then in that order of the three.
- The refusal is decided after the entries are put in order, as
  margin-table-snapshot-load found for `0x2da0cd0`: in five builders a
  loop compares each entry's key with its neighbour's and leaves when two
  are equal. With the loop's `jne` made a `jmp`, the repeated key is read
  in that collection, both next to itself and with another key between,
  and nothing else in the sample changes (5 mutations).
- All 48 written results are read again to the same bytes, with names and
  without.

## Results

| Measure | Result |
|---|---|
| Inputs | 80, each as the model says, on the first run of the model |
| Read | 48 (40 order, 8 twice) |
| Refused | 32, all `duplicate key` |
| Written results read again, with names and without | 48 of 48 give the same bytes |
| One-byte instruction mutations | 5 of 5 turn both repeats of their map into a read and change nothing else in the sample |
| Other hasher keys; other fill of two record words | same bytes |
| `tests/test_clearinghouse_collection_order_115.py` | 5 tests |

## Limits

- What was seen before the model was written, in exploratory runs that
  are not in the packet: the outcome of one key twice for all 25
  collections; five numbers or addresses coming back in order; two dates,
  and the two `s` keys, each pair both ways; that `p` holds an asset and
  one of three names. Not seen before: `s` before `p` and the order within
  `p`, five dates, the repeat with another key between, the two lists with
  five entries, and the place of the address with its first byte set.
  Those held on the first run.
- At most seven entries. A sort may take another path for longer inputs;
  none is run.
- The entries of one collection differ only in the key, so for the sets
  and for the mutated runs the packet does not show which of two equal
  entries is kept.
- Numbers up to 70,000. Four addresses differ in their last two bytes; the
  fifth has only its first byte set (`0x80`) and comes back last.
- The sorting itself is seen by its outcome; the five loops are read, the
  sort routines are not. The builders of the other maps and of the sets
  are not read.
- `pxs2` entries are given with the time `u`, so that the form without
  names has its three elements (see clearinghouse-elements).
- Modelled, not run: as in clearinghouse-elements.
- `verify.py` loads the verifiers of 16 earlier packets; `records.json`
  holds their SHA-256 (`depends`). `tools/x86_115.py` is not pinned.
- The other fifteen maps and sets were not checked against the
  thresholds margin-table-snapshot-load gives for `0x2da0cd0` (another
  sort from 21 entries, a tree from 65).
- No Rust comparison in this packet. No progress gate is requested.

Next question: the same for the sequenced maps of `Hip3` beyond the
backstop, and inputs long enough to leave the short path of the sort.
