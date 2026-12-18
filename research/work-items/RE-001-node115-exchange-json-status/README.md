# RE-001 #3929 · Compact JSON status variants

Component exchange. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout b2411b4d2c. Both .text FDEs have blank ownership in S3.
This packet follows the [exchange reply writers](../RE-001-node115-exchange-reply-writers/README.md).

## Evidence

| ELF VA range, exclusive end | Edge into map entry | Tail jump | Raw equal | Equal outside relocations | CFI rows |
| --- | --- | --- | ---: | ---: | ---: |
| 0x51833f0..0x51837c5 | 0x51840d1 → 0x508eb30 | 0x508ebea | 903/981 | 889/889 | 12 |
| 0x51837d0..0x5183a3b | 0x51841b1 → 0x50686f0 | 0x50687aa | 579/619 | 563/563 | 8 |

The twapOrder success branch writes the key `running` and passes `twapId`
to 0x5077210. The twapCancel success branch writes the string `success`.
Both error branches use `error` and escape a variable string. The cancel array
writer also calls 0x51837d0 at 0x507ba2c. This agrees with the earlier
[TWAP result analysis](../RE-017-node115-replica-twap-json/README.md).
The enum names in [replies.rs](replies.rs) are inferred.

[records.json](records.json) records all 37 four-byte relocations with
-4 addends, caller edges, FDE offsets, decoded frame rows, raw differences
and hashes. The checker validates PC32 literal references, PLT32 destinations
and the GOTPCREL panic slot. The unreachable branch loads a serde_json
Location at 0x64a3ee8. The source file suffix and 768:42 agree across
different build paths. The two FDEs have no LSDA. Only frame PCs are made
relative to the function start when comparing readelf -wF rows.

## Comparison

Two builds agree on [unlinked sections](objects.bin). All 1,452 bytes
outside relocation fields match, 1,482/1,600 raw, zero raw-equal bodies.
Changing the low bit of any byte or truncating either body fails.
The same build matches the 552-byte escape helper at 0x50a3510 and
142-byte reserve helper at 0x5963a10 outside their own operands.
The escape table and hexadecimal alphabet compare directly through the
two relocated slots. No helper credit. The local map entry writer has
501 bytes versus 492 at 0x5077210. The callee graph, absolute paths,
linked exception metadata and whole component identity remain open.

## Reproduce

Use Linux x86-64, rustc 1.95.0, Python 3 with pyelftools and Capstone,
GNU readelf and the cached locked dependencies in [build.sh](build.sh).
The probe retains collect_str and reserve users following the
[retracement probe](../RE-005-i3912-retracement-json/probe.rs).
A mixed JSON and MessagePack probe emitted a 327-byte cancellation
function calling format_escaped_str. Here the quotes are inlined and the
escape loop stays shared. No node or probe execution. Initial capture
used --record, then --register and make catalogue.

```sh
set -eu
p=research/work-items/RE-001-node115-exchange-json-status
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/status-a work/status-b; do
    python3 -B "$p/replay.py" --check "$d" >"$d.log"
    diff -u "$p/offline.log" "$d.log"
done
objdump -d -Mintel --start-address=0x51833f0 --stop-address=0x5183a3b artifacts/node/115/hl-node
```

No gate changes. Next compare the five-arm order item at 0x51899c0.
The trial with Error last and layout stand-ins emitted 1,917 versus
1,904 bytes with different stack slots for the two struct variants.
