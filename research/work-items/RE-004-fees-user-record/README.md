# RE-004 #3913 · Does the model also match the enclosing fee UserState?

Fees, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 783c219106. Static ELF VAs, exclusive ends. The enclosing
rmp-serde specialization is dependency code. The derived byte-sequence
visitor is first-party fees, following the classification of the related
[0x1810b60 visitor](../RE-004-node115-fee-state-visitors/).

## Caller chain and observed layout

The paired reader at [0x1b6e480](../RE-004-fees-user-pair/) calls
0x19bdf20 at 0x1b6e929. Its byte-sequence arm reaches 0x180d5b0 at
0x19bf420. Each is the only indexed direct caller of the respective
body. Calls at 0x19be0e4 and 0x19be165 read optional User and UserFeeState.
The next fields are the user map (0x18e5980), optional Date (0x22a4ce0)
and token map (0x1ae3910). The map path reaches [UserFeeState](../RE-004-fees-user-state-rmp/)
directly at 0x19bf266 and [Date](../RE-004-fees-trial-nested/) at 0x19bf1ff.
The five names on duplicate exits are F, T, l, m and r. They share the
duplicate-field format at 0x43351a and the 19-byte Display adapter at
0x24a7c50, whose last field uses 0x64df720 to reach Formatter::pad.

This supports the record and sequence order in [row.rs](../RE-004-fees-user-pair/row.rs).
The decoded UserState contains an optional UserFeeState. The names refer
to different levels. The [result cleanup](../RE-004-fees-user-cleanup/)
checks map offsets and allocation strides independently. The model leaves
economic units, original type names and the complete map logic uncertain.

## Comparison

| Full interval | FDE | Raw | PC32 | PLT32 | GOTPCREL | LSDA |
|---|---|---:|---:|---:|---:|---|
| 0x19bdf20..0x19c023f | 0x1098ee8 | 8527/8991 | 54 | 42 | 26 | 176 B at 0x1b0710 |
| 0x180d5b0..0x180dd00 | 0x1086b80 | 1823/1872 | 2 | 8 | 4 | 52 B at 0x1a39bc |

Both post-LTO STT_FUNC extents agree with the target FDEs. All bytes
agree after applying S + A - P at the listed four-byte object fields.
Bindings in census.py are discovery hypotheses. Replay checks the
symbol order, repeated references, direct edges, GOT targets, five
panic locations by line, column and path suffix, personality, CFI
and LSDA. Path prefixes differ. The table at 0x502dec contains 627
PC32 entries using bases +0, +900, +972, +1872, +2052, +2124, +2304
and +2484. Each resolves to a decoded instruction start. The copies
at 0x4b34790 and 0x47e4d60 differ in call targets and are excluded.

The 16-unit pair build gives 8347 and 1843 bytes. Changing only the
codegen unit count to four recovers both extents and all placements
with the same generated Rust input. This identifies a reproducing
configuration. The original build settings are unknown. The [records](census.json)
preserve the shorter controls, targets, references, unwind and candidate
comparisons. Among 24 distinct direct destinations of the enclosing
record, 21 agree outside fields. The two B-tree drops differ in
instruction order and the unwind PLT is external. These comparisons
supply no extra helper credit. Indirect resolution, remaining transitive
bodies and the full fees denominator remain open.

## Reproduce

From the repository root with Linux x86-64, rustc 1.95.0, GNU nm,
Python 3.12 and Capstone 5. Use the pair packet's locked offline
build first. The Rust tests run only the independent model.

```sh
set -eo pipefail
q=research/work-items/RE-004-fees-user-pair
p=research/work-items/RE-004-fees-user-record
bash "$q/build.sh" | diff -u "$q/build.log" -
bash "$p/build.sh" | diff -u "$p/build.log" -
python3 "$p/census.py" | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Regenerate with `python3 "$p/census.py" --write`. The [replay](offline.log)
requires identical records from two builds and rejects 86904 single-bit
changes, 136 shifted bindings, four shifted extents, 22 data or unwind
mutations and 14 dynamic pointer changes. See [build.log](build.log).
