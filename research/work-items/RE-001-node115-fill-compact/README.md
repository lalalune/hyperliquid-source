# RE-001 #3929 — compact JSON fill writer at 0x514c900

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting tree d99a5fc8e4. Static analysis only. The bounded question is whether
the [tuple line writer](../RE-012-node115-tuple-line-writers/)'s fill element
can be reconstructed as one complete, previously unassigned FDE.

## Observations

The unassigned S3 ledger row and the ELF FDE agree on the .text VA interval
[0x514c900, 0x514ce06). Four direct calls are checked at instruction boundaries.

| Caller FDE start | Call site | Evidence |
| --- | --- | --- |
| 0x50e5300 | 0x50e53f3 | Previously compared address and fill pair |
| 0x50785c0 | 0x50786f7 | Single record |
| 0x5078c20 | 0x5078d65, 0x5078e85 | First and subsequent elements, 0x128 stride at 0x5078eb6 |

The writer starts with a literal opening brace and emits up to 22 entries.
[check.py](check.py) lists the keys and entry VAs in order. Three keys come from
55-byte adapters that test the compound state and tail-call the entry writer.

| Adapter | Key | Entry |
| --- | --- | --- |
| 0x5209e50 | hash | 0x5073b20 |
| 0x5209a80 | liquidation | 0x5081bd0 |
| 0x5209e90 | feeToken | 0x506bee0 |

The liquidation helper leads to the [known nested record](../RE-007-i3916-liquidation-info-json/).
The method niche at +0x85 skips liquidation on byte 2. Zero tags at +0x102,
+0x113 and +0x10 omit cloid, builder and priorityGas respectively. The writer
always calls the twapId entry with the base pointer. It routes coin and feeToken
to the same entry and dir to a different one. The three optional fee amounts
(builderFee at +0xe0, feeTrialEscrow at +0xf0, deployerFee at +0xf8) test
the ordered binary64 key against 2^63. Positive zero alone has that key.
Negative zero maps to 2^63 − 1. The zero test does not establish which
floating-point inputs are valid upstream.

## Inference and scope

I assign this specialization to orderbook because it writes the trade fill
itself, including oid, cloid, side, crossed, startPosition and closedPnl.
The generic tuple writer remains foundation. [replies.rs](replies.rs) uses
independent layout models. Coin as a String newtype and dir as String reproduce
both distinct entry bodies outside their relocation fields. Names, wrapper
types, numeric formatting and enum definitions remain provisional. The probe
models the field-selection and call sequence, without claiming JSON value
equivalence for the nested types.

## Comparison and controls

[objects.bin](objects.bin) is the unlinked rustc section. [records.json](records.json)
contains both body digests, raw differences, all operand records, caller edges,
decoded CFI and helper results. 1,111/1,286 bytes agree raw and 1,106/1,106
agree outside 45 four-byte ELF relocation fields, all with addend −4.
The checker resolves 20 PC32 literals including the closing brace, 24 PLT32
calls with FDE and symbol checks, and the Error::syntax GOT slot 0x64e0b08
with RELATIVE value 0x5c54800. Destinations come from #115. Only the relocation
fields are masked. All 16 decoded CFI rows agree with relative PCs and whitespace
normalized. Neither side has a function exception table.

Each one-bit mutation of one target byte at a time and a one-byte truncation
are rejected (1,287 controls). An earlier direct comparison of the ordered key
compiled to a plain zero test (1,234 bytes). Using absolute distance zero
gave 1,298 bytes with repeated field-address computations. Retaining the
count function's reference ABI gave 1,286. These are probe choices, as is
forcing SerializeStruct::serialize_field inline in a scratch copy of
serde_json. Compiler v0 names distinguish entry types. The source tree is
unchanged by the build.

[offline.log](offline.log) lists 10 helpers matching outside their own fields
and six unequal extents. No helper credit here. Further work includes the
time, oid, cloid, builder, twapId and priorityGas entry bodies, transitive
relocations, physical unwind encoding and final link. No vtable dispatch is
observed in this FDE. No gate change.

## Replay

From the repository root with Linux x86-64, rustc 1.95.0 (59807616e),
Python 3.12.3, pyelftools 0.33, Capstone 5.0.7 and GNU readelf 2.42.
[build.sh](build.sh) uses the locked RE-006 TWAP harness offline (Cargo.lock
SHA-256 5217ea8b06cbfee8940986542ccd4bc5b95613a44d5d41270b626a4c36c21cd0),
serde_json 1.0.154 with raw_value, ThinLTO, 16 CGUs, opt-level 3 and overflow
checks. The checker adapts the MIT [TokenInfo comparison](../RE-001-node115-token-info-pretty/).
Initial capture used --record then --register. No target or probe execution.

```sh
set -e
p=research/work-items/RE-001-node115-fill-compact
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/fill-a work/fill-b; do
    python3 -B "$p/check.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```
