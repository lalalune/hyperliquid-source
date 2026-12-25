# RE-001 #18085 — Does a return-ending map drop prefix cover both exits?

Foundation and action-wire, static Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base f19840b2ad48a81cd7514edf53d62e08c378d95a. Only this packet changes.

## Reproduce

From repository root with Python 3.12.3, assertions enabled, Capstone 5.0.7.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-component-denominators/i18085-prefix-audit/map-drop
PYTHONPATH=tools python3 "$p/check.py" | diff -u "$p/raw.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_catalogue_inventory_packets
```

## Evidence

Previously ../caller-landing stopped at the map call at caller +1817.
These ELF VAs connect that call to the same targets as the inlined
nonzero visitor exit at +962. See raw.log for instructions and LSDA rows.

| Caller | Map drop | Iterator drop | Content drop |
|---|---|---|---|
| 0x2024570 | 0x21dc080 | 0x2823920 | 0x21d8eb0 |
| 0x3a7d0d0 | 0x3b65110 | 0x3d62070 | 0x3b62630 |

Both map FDEs span 74 bytes. A 29-byte prefix through ret loses
15 bytes of normal tail transfer and 30 bytes of exception handling.
Iterator drop receives base+32. If byte zero of base differs from 22,
normal execution jumps to Content drop at +39. The iterator call's
landing at +44 checks the same byte and calls Content drop at +55
unless equal, then resumes. A nested failure selects +68.

The callers use rsp+128 as base, rsp+160 for iterator drop. The same
guard appears at +986 and at +1752 on the landing from +981. Both
secondary paths use slot 0x64df4c0 to 0x1680cab. Inferred type names
follow the registered compiled candidates. Iterator bytes alone cannot
distinguish the identical instantiations.

## Implementation and comparison

Replayed RE-002-node115-deps-wave-newtypes compiled Rust body at
offset 22444, 16 codegen units. Both 55/74 raw and 54/54 outside
four-byte masks at 12, 40, 56, 64 and 70. Redirecting +55 to the
iterator entry still qualifies despite changing the callee. Inverting
the exceptional guard fails comparison in both. No rebuild.

## Results and limitations

Two full comparisons and four corruption controls passed, as did
12 inventory tests. Existing dependency windows only. No registration,
gate, runtime or source LSDA claim. Next resolve the iterator's own
remaining-element cleanup and its data stride across these two callers.
