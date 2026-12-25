# RE-008-i3912: pretty JSON row loops of VecDeque<(Time, OraclePxs)> (#3912)

Two #115 functions, 0x25fabc0 and 0x50f4e10 (1,323 bytes each, 2,646 bytes), are the out-of-line
`<slice::Iter<(Time, OraclePxs)> as Iterator>::try_fold` row loop that `Serializer::collect_seq` runs over each half
of a `VecDeque<(Time, OraclePxs)>`, for serde_json 1.0.154 with `PrettyFormatter` into `Vec<u8>`. Their callers are the
registered deque entry writers 0x25a5750 and 0x506c930 of [RE-008-node115-pretty-state-writers](../RE-008-node115-pretty-state-writers/README.md),
whose README lists these loops as not credited (its build gave 1,278 bytes).

Both windows **match #115 byte for byte outside relocation fields**: equal length, 2,492 of 2,646 bytes raw-equal,
every differing byte inside a relocation field. The operand check passes (13 direct calls to function starts, 3 GOT
functions, 1 GOT external, 3 relocated data, 1 constant). Two builds in different directories reproduce both bodies
([offline.log](offline.log)).

## What changed against the RE-008 stand-in types

The harness is a copy of the RE-008 harness. Only the `psw_rows` binary is built (3 codegen units), and two types in
`harness/src/types.rs` differ:

* `Time::serialize` delegates to the inner value (`self.0.serialize(s)`, `#[inline(always)]`), so the loop calls the shared
  `collect_str::<&&InnerTime>` itself. #115 builds a two-level reference on the stack before it calls the shared
  `collect_str` 0x2506190 (10 or more callers in #115). With the RE-008 type the build called an out-of-line `Time::serialize`.
* `OraclePxs` rows are `[OraclePx; 3]` with `OraclePx { u: InnerTime (skipped at the epoch), p: u64, d: u64 }`, 96 bytes per
  row like the RE-008 `[[u64; 4]; 3]`. With the RE-008 type, writing a row can never fail, so the build dropped the error
  check after the call to `OraclePxs::serialize` (0x2d18300 in #115). #115 keeps that check (`test rax, rax; jne`). With a
  text-written time in the row, the call can fail and the check stays.
  The row layout follows `src/node115-risk-state-codecs/l/src/oracle.rs` (`OraclePx { u: DateTime, p: Px, d: Px }`).

Negative result: with the same two type changes in the RE-008 harness itself, these two windows are gained, but the
`psw_sets` binary loses 0x50823d0 (`serialize_entry::<str, BTreeSet<Ipv4Addr>>`, 1,575 bytes) at every tried
codegen-unit count (1 to 10, 12, 16). So this packet has its own harness and RE-008 is unchanged.

## Observed, inferred, unknown

* Observed: equal length and equal bytes outside relocation fields for both windows; call sites 0x25a58a2/0x25a58ba and
  0x506ca82/0x506ca9a; callees 0x2506190 (`collect_str`) and 0x2d18300 (`OraclePxs::serialize`).
* Inferred: the time is a text-written datetime, and writing a row of oracle prices can fail. Only the call
  shape and the error check are observable, not the field types. `Time`, `InnerTime` and `OraclePx` are stand-in names.
* Not checked: LSDA contents. Relocation fields are masked; their values were not produced by a link.
* Attribution: a generic instance of core and serde_json code, credited to `foundation` with `vendored-crates` as the
  dependency (shard `research/byte-windows/pretty-oracle-rows.json`). Not first-party action-wire credit.

No gate is changed.

## Reproduce

```sh
p=research/work-items/RE-008-i3912-pretty-oracle-rows
d=$(mktemp -d); bash $p/build.sh $d            # rustc 1.95.0, offline, locked; under a minute
python3 -B $p/census.py --verify --rebuild $d
python3 tools/run_tests.py --only tests/test_node115_pretty_oracle_rows.py
```
