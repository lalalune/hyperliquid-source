# RE-011 #3917 · First-party panic sites in other functions

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis of the captured ELF. No execution.

## What can be checked outside the original eleven functions?

The [earlier builds](../RE-011-i3917-bridge-own-locations/) positioned
statements using #115. This check follows all 18 references in that
ledger from their FDE starts. It then looks for separately stored copies
of each 24-byte Location. It uses the relocated filename bytes, length,
line and column. The scan covers relative pointer slots in
`.data.rel.ro` with names in `.rodata`. It has no line or column cutoff.

Five records representing four positions have matching copies. Six
additional functions reference selected copies at disjoint addresses.
The counts below include the original objects.

| Source | Original object(s) | Objects | Selected additional objects |
|---|---|---:|---|
| base/src/l1_map/entry.rs 60:13 | 0x647dc70 | 3 | 0x642fad8, 0x649cbf0 |
| base/src/l1_map/entry.rs 64:17 | 0x647dc88 | 5 | 0x642faf0, 0x649cc08 |
| l1/src/qtys/impl_ntl.rs 6:1 | 0x644d780, 0x64aa4d0 | 5 | 0x646e948 |
| l1/src/qtys/mod.rs 833:1 | 0x648bd40 | 16 | 0x6486c30 |

The two map sites have the same order and 24-byte spacing in all three
pairs. Each use passes the 20 bytes `Out of bounds access` to 0x1680bd0
via 0x64df770. The strings themselves occupy three different addresses.
For the quantity sites an unsigned carry branch immediately following
an addition reaches the Location load. These calls clear EDI and go via
0x64e4ea8 to 0x4524e40. The call shape alone cannot distinguish the two
quantity types or the two map lines.

Three cid.rs records, six bridge2.rs records and the bridge_request.rs
record occur just once each under this scan. The four references to
bridge2.rs 477:60 all use one object. [The report](locations.json)
retains the complete copy sets and the checked instructions. The
witnesses were chosen with knowledge of #115. Repeated storage corroborates
the binary attribution only. Establishing all 15 positions independently
still requires source or build evidence outside this image. No owner,
window, source placement or identity gate changes.

## Offline check

Run from the repository root with Python and Capstone as in [the log](offline.log).

```sh
p=research/work-items/RE-011-i3917-bridge-location-peers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py"
```

The check rejects a witness in the original function set, reuse of another
original object, a real impl_ntl.rs object at line 682 and a changed call
destination. Pass `--write` only to regenerate the report.
