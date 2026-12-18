# RE-012 #3921 · Are missing reserve and DEX rows omitted?

Info API, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF analysis on source base 4afce5e6d6. All addresses are
linked VAs with exclusive ends. No captured code or probe executed.

## Evidence

Both array writers preserve the key and emit a literal null value
when the outer discriminant is two. The branch follows the key and
comma. The common path checks for four bytes of space, writes
0x6c6c756e little endian and advances the byte vector by four.

| Response | FDE | First and later tag checks | Null store | Present writer |
|---|---|---|---|---|
| allBorrowLendReserveStates | 0x2eb1f00..0x2eb29a8 | +0x55f, +0x959 dword | +0x69c | 0x2f0fa60 |
| userStarState dexToState | 0x2eb5d00..0x2eb68f6 | +0x3f6, +0xa26 byte | +0x73c | 0x2f181c0 |

Names follow the [request table](../RE-001-i11361-w20-info-request-evidence/table.md).
[census.py](census.py) checks the signed slots in 0x642598 used by
0x2f00c30. Slot 41 reaches 0x2f01138, then 0x2ef94c0 and the array
call at 0x2ef95d5. Slot 54 reaches 0x2f014e2. After the payload copy,
0x2f014ff calls 0x2f00880. The path continues via 0x2f180e0 and
0x2ec7990 to the array call at 0x2ec7af2. The dexToState key is
at 0x64452c. Neither case establishes which keys the reader supplies.

## Implementation and controls

[ser.rs](ser.rs) adapts the MIT hybrid map iterator and amount model.
The reserve key is modeled by a derived usize wrapper. Four optional
amounts and four amounts occupy a 96-byte value. The DEX key is a
String and its two-byte value holds isReduceOnly and
isBackstopLiquidatorDepositAllowed. Wrapping each value in Option
preserves strides 104 and 32. These types explain the marker and
compiled layout. They are inferred. The required-value control removes
only the outer Option and yields 2698 and 3008 bytes respectively.

| Array | Raw equal | Four-byte fields | Placed | Same-size single-start candidates |
|---|---:|---:|---:|---:|
| Reserve | 2654 | 22 | 2728/2728 | 17 |
| DEX | 2976 | 26 | 3062/3062 | 8 |

Only the stated FDEs match outside the relocation fields. The object
placements use S + A - P. Moving any destination by one or flipping
the initial opcode fails. The empty branches at +0x7f and +0x6e,
both tag checks per writer and null stores are checked separately.
All compared CFI and LSDA sites agree. Seven helper placements
receive no new credit. They cover both present row writers, the
closing brace append, unsigned decimal writer, escaping, reserve
and grow. Field bytes, digit and escape tables, relative slots and
tree panic locations are checked. The vendor path at 0x6461390
differs and only its panic coordinates are compared. Field callees,
wrapper and reader integration, original types, external runtime
bodies and linked unwind pointers remain outside this result.
Shared dependency windows only. No gate change.

## Reproduce

Use fresh directories from the repo root with cached dependencies.
[build.sh](build.sh) uses locked offline Cargo and rustc 1.95.0 at
opt-level 3 with overflow checks, 16 rlib codegen units and four for
the ThinLTO static library. Two allocator cfg warnings were observed.
[offline.log](offline.log) records versions, object manifest hashes
and both replays. [census.json](census.json) retains the bytes,
references and negative controls.

```sh
set -eu
p=research/work-items/RE-012-info-nullable-market-flags-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
rustfmt +1.95.0 --check --edition 2021 "$p/ser.rs"
for d in work/i33O work/i33P; do
    bash "$p/build.sh" "$d"
    (cd "$d" && sha256sum -c nullable.sha256)
    python3 -B "$p/census.py" "$d"
done
diff work/i33O/nullable.sha256 work/i33P/nullable.sha256
```
