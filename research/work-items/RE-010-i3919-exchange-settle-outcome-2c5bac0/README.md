# RE-010 direct outcome settlement insertion shape

Component `exchange`, issue #3919. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

Question: does the direct outcome-settlement body `0x2c5bac0..0x2c5be8e` use the
same outlined insertion as the already matched 706-byte outcome bodies?

Result: no byte window is claimed. The target has a different insertion shape:
its ordered-set search is inlined and only vacant insertion is outlined. The
closest tested Rust body is 969 bytes, not the 974-byte target.

## Target observations

* The exact FDE is `0x2c5bac0..0x2c5be8e` (974 bytes), with a `0x128`-byte
  stack reservation.
* It calls `0x2c20a90` at `0x2c5bbaa` and `0x2c5bbe8`, loads fallback through
  GOT `0x64e7de8`, and uses the 24-byte error text `invalid settlement price`
  at `0x60e7a4`.
* The nonzero-user path searches the ordered set inline, calling `memcmp`
  indirectly through GOT `0x64dfb50`.
* Its only insertion call in this body is `0x26dc590` at `0x2c5be53`. That
  callee exact FDE is `0x26dc590..0x26dc6a5` (277 bytes).
* In contrast, matched body `0x55d4150..0x55d4412` calls the whole insertion
  helper `0x51d3200`. The new target is therefore not another copy of that
  matched body.

`0x26dc590` is independently registered as `node115-coll-w12-26dc590`; no
callee credit is claimed here.

## Probe results and inferences

| Probe | Bytes | Insertion code generated in the body |
| --- | ---: | --- |
| direct `BTreeMap<Address, ()>` entry | 969 | inlined search, `memcmp`, outlined `VacantEntry::insert_entry` |
| always-inline entry helper | 1,003 | inlined search, `memcmp`, outlined `Entry::or_insert` |

The direct probe reproduces the target callee split, but reserves `0xf8` stack
bytes and is five bytes shorter. It is not a relocation-qualified match. The
helper is a negative control for the insertion symbol. An attempted
`Entry::is_vacant` final variant is invalid on rustc 1.95.0 (`E0599`: no such
method), so that hypothesis was not used.

`BTreeMap`, addresses, field names and source-level entry operations are
inferences from generated code, not recovered source facts. No semantic or
identity gate changes. The exchange identity gate remains open.

## Reproduce

Requires rustc 1.95.0 and the pinned vendored dependencies. All three builds
are clean, locked and offline. No captured code is executed.

```sh
python3 -B research/work-items/RE-010-i3919-exchange-settle-outcome-2c5bac0/verify.py
python3 -B -m unittest tests.test_exchange_settle_outcome_shape_115 -v
(cd research/work-items/RE-010-i3919-exchange-settle-outcome-2c5bac0 && sha256sum -c MANIFEST.sha256)
```

`records.json` archives the complete target bytes, call-site observations,
probe symbols and limitations. `rebuilt.hex` contains the 969- and 1,003-byte
probe bodies. `offline.log` records both reproducible direct builds and the
helper build. The focused tests corrupt target instructions, RIP bindings and
probe symbols to check that the assertions reject them.
