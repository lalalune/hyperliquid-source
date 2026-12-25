# RE-012 · Which block events reach each auxiliary writer?

Node runtime identity, #3927. Linux x86-64 node #115, base
`7fc43b933f9f4a71e389f6d057558af1a8da10b5`.
The static image is `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Only independent local programs run in this work.

## Question and result

The [earlier writer study](../RE-001-node115-alt-line-writer-placements/)
found a common implementation of the rolling writer and several forms of
the JSON line writer. Each rolling writer left its call to `put<T>` open.
The line writers in turn left the record call open. An example type had
the right effect on the outer code but could not identify these edges.

This packet ties eight producer paths to 24 rolling writers, 24 line
writers, eight event bodies and sixteen headers. It binds the 48 calls
and the fill tuple's hex slot. It keeps the previous partial placements
as the registry sources, including the same 49 relocation masks. The
reader can reproduce all 21,120 bytes after placement. The raw count
stays 20,972/21,120.

| Output stream | Element bytes | Direct event | Single header | Batch header |
| --- | ---: | --- | --- | --- |
| node_trades | 232 | 0x51cb3e0 | 0x51cd980 | 0x51cd830 |
| node_fills | 320 | 0x514c900 | 0x51cdda0 | 0x51cdf00 |
| node_raw_book_diffs | 88 | 0x51ccfc0 | 0x51ce050 | 0x51cd440 |
| node_twap_statuses | 168 | 0x51ccb60 | 0x51ce6f0 | 0x51cd6e0 |
| node_order_statuses | 296 | 0x51cce30 | 0x51ce850 | 0x51ce300 |
| misc_events | 248 | 0x51cb290 | 0x51ce1a0 | 0x51cd590 |
| hip3_oracle_updates | 200 | 0x51cccc0 | 0x51cdae0 | 0x51ce450 |
| system_and_core_writer_actions | 304 | 0x51cd2e0 | 0x51cdc40 | 0x51ce5a0 |

For fills the direct serializer in the table writes the second member
of a pair. The address comes first. Its 20 bytes are followed by the
fill at +24. Both grouped writers route each pair to the same fill body.

## Distinguishing identical code

[The recorder model](../../../src/bridge/src/finalized_withdrawal.rs)
records the slot order. [The runtime](../../../src/node-runtime/src/aux/output.rs)
sets the names and modes. The constructor builds TWAP after fills.
In the final slot order, raw book diffs precede TWAP. A missing output
flag can disable a recorder. Enabling fills also enables TWAP.

[families.py](families.py) records the inferred assignments and the ELF
coordinates. [identify.py](identify.py) checks each assignment from
both ends of the route.

1. The per-event producer has separate calls for direct and single
   output. For the single form, the last five stores write the 32 bytes
   after the event. Their base relative to the record argument gives
   the element width. At the batch call, the drain at 0x51fd0d0 loads
   slot `0x3b0 + 0xc8 * i` for the writer and passes the vector record
   at `rsp+0x10`. These are instruction checks at the recorded sites.
2. The single header places its block number at the element width.
   The batch form places it at +24 after the vector. Both write the
   two times first, then the number, then the event list. Every
   compiled event and single header has one match outside its actual
   relocation fields among **all** indexed text FDEs of its length.
3. The eight batch headers have identical unplaced sections. Seven
   single-event entries also share one body. For each entry, require
   a unique match that calls the independently located event at the
   compiler's operand sites. A batch must use the same event for its
   first and subsequent elements. A header must have one candidate
   calling that specific entry.
4. The bare 388-byte `put` has 30 matches and the 477-byte rolling writer
   has 37. Only one candidate in each group reaches the appropriate
   child. The call from the producer must agree with the rolling writer
   and the two local roots must reach the very same linked definition
   of `put`. The fill address uses the sole GOT slot targeting the
   separately checked `to_hex_raw` implementation at 0x2eabb50.

The addresses were observed during investigation. These cross-checks
use one release. The producer and child calls constrain one another.
The results establish consistency with this layout. The assignments
were known during development and the original source types remain
inferred.

## Seven new complete comparisons

| Start | Role | Bytes | Raw equal | Fixed equal | Fields |
| --- | --- | ---: | ---: | ---: | ---: |
| 0x50785c0 | Single fill entry | 758 | 709 | 698 | 15 |
| 0x5078c20 | Repeated fills | 1,183 | 1,115 | 1,099 | 21 |
| 0x5081bd0 | Optional liquidation | 475 | 442 | 435 | 10 |
| 0x508a990 | Optional TWAP trigger | 475 | 442 | 435 | 10 |
| 0x5093590 | Two trade sides | 604 | 564 | 552 | 13 |
| 0x51cb5c0 | New, update and remove book changes | 1,277 | 1,156 | 1,141 | 34 |
| 0x5a0f610 | Six TWAP status cases | 967 | 875 | 875 | 23 |
| Total | | 5,739 | 5,303 | 5,235 | 126 |

All seven are relocation-qualified. Zero are raw-equal or unmatched.
The first five belong to vendored Serde specializations and the two
record types are attributed to orderbook. The [shard](../../byte-windows/node-runtime-block-event-lines.json)
counts each interval once. The wider link checks 167 complete functions
covering 72,628 bytes, with 1,827 instruction operands. That graph is
supporting evidence. No acceptance gate changes.

## Rebuild and controls

Use Linux x86-64, rustc 1.95.0 (LLVM 22.1.2), Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.33. From the root of a checkout with
the pinned artifact and offline dependencies, the fast replay is

```sh
p=research/work-items/RE-012-i3927-block-event-lines
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
sha256sum --quiet -c "$p/inputs.sha256"
python3 -B "$p/audit.py"
python3 -B -m unittest discover -s tests -p test_block_event_lines_115.py -v
```

The full compiler replay uses the version of const-hex in the
[EVM block writer lockfile](../RE-011-node115-evm-block-writers/harness/Cargo.lock).
If the archive is missing from the usual Cargo cache, put the
[crates.io archive](https://static.crates.io/crates/const-hex/const-hex-1.14.0.crate)
at `work/const-hex-1.14.0.crate`. [program.py](program.py) checks its
SHA-256 `4b0485bab839b018a8f1723fc5391819fea5f8f0f32288ef8a735fd096b6160c`
against that lock before extracting into a temporary directory. It also
uses vendored cfg-if 1.0.5 and cpufeatures 0.2.17. No network fetches
are part of the replay.

```sh
export GIT_CONFIG_GLOBAL=/dev/null CARGO_NET_OFFLINE=true
python3 -B -u "$p/build.py" --repeat
cargo +1.95.0 test --offline --locked --manifest-path src/node115-startup-output/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path src/node-runtime/Cargo.toml --test aux_output -- --test-threads=1
```

[offline.log](offline.log) is stdout from `build.py --repeat --write`.
Use `--write` only to regenerate the two data files. Both clean builds
reproduced [the sections](bodies.bin) and [the evidence](records.json).
The first log banner comes from the reused RPC comparison code. Cargo
reports the existing chrono cfg warning on stderr.

* [events.rs](events.rs) keeps one common layout and passes a slice to
  the list serializer before the colon. With an ordinary Vec the fill
  entry is still 1,183 bytes with the same 21 operands, but 40 fixed
  bytes differ. Changing `block_number` to `block_numbex` survives the
  instruction comparison and fails the key check.
* [cases.rs](cases.rs) compares file output with explicit JSON vectors.
  Direct and rolling paths each write 1,024 lines and 2,028,047 bytes
  over the eight families. Cases include the empty batch, singletons,
  repetitions, all forty order statuses, six TWAP statuses, five time
  in force values, and 256 fill patterns. Selected fill values and
  groups exercise 6,145 short-output limits. A disabled writer and
  daily and hourly changes are checked in temporary directories.
* [check.rs](check.rs) uses the real startup settings parser and the
  [existing 512-row matrix](../RE-012-node115-aux-output/writers.tsv).
  The runtime tests check construction and mode handling separately.
* [compiler.py](compiler.py) adapts the offline
  [query harness](../RE-008-i3926-query-writers/), extending temporary
  Serde copies with a map value method and preserving separate decimal
  calls. Stock and projected programs agree on file contents.
  [verify_events.py](verify_events.py) follows the typed Rust symbols,
  checks the actual ELF relocation records, linked and reference
  placements, literals, GOT slots, frame information and 51 switch
  entries in both projected links. The named target assignments are
  in [roles.py](roles.py). Unwind comparison permits trailing CFI padding.

The report's `layout` rows give VA, archive offset, length, section hash
and the original relocation offsets for 93 functions. The 35 distinct
unplaced bodies share file offsets when identical. The `graph` rows give
VA, length, operand count, source and target hashes for the wider link.
The fast audit replays the 93 archived bodies. The compiler run also
checks the remaining support objects and native and local data references.

## Scope and provenance

The fill selection and layout build on [the compact fill](../RE-001-node115-fill-compact/).
Direction labels and the order status table follow the
[trade direction](../RE-001-node115-trade-dir-override/) and
[order enum](../RE-006-order-status-5196f30/) studies. The standalone
pair follows the [tuple probe](../RE-012-node115-tuple-line-writers/).
The EVM hash uses the [fixed-width formatter](../RE-011-evm-pretty-transfer-5af7500/).
All new code is MIT. Upstream sources keep their existing licenses.

These are record projections with supplied values. The example actions
and ledger deltas cover only Noop and a Withdraw record respectively.
Other variants are rejected. Numbers use finite example values and
ordered price inputs are supplied by the caller. No order execution,
state transition, signing, data publication, or captured code execution
is involved. Twelve call destinations remain outside the body comparison.
The report lists the observed extents in each link. Two of them, the
liner drop and the SIMD hex helper, have equal lengths without a full
comparison here. Separate file handling, clock formatting, several price
and amount paths, ledger, action and trade direction bodies remain open.
