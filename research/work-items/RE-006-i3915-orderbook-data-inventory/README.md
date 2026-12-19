# RE-006 #3915: data and vtables the named orderbook functions refer to

- Component: `orderbook`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for addresses, sections, relocations and reference counts. Inference for the kind
  `vtable`, which rests on word layout. No data is compared with rebuilt data, and no window or gate changes.

## Question

Which data must be reproduced along with the 1,228 functions that the
[ownership inventory](../RE-006-i3915-orderbook-ownership-inventory/README.md) names as orderbook?

## Result

The functions refer to 1,939 distinct data addresses. [data.tsv](data.tsv) has one row for each, with the number of
functions that use it. The input is the 1,208 reviewed orderbook windows and 20 core-file functions of the ownership
inventory, so this packet is regenerated (`data.py --write`) whenever that inventory is.

| Section | Kind | Addresses |
| --- | --- | ---: |
| `.rodata` | constant or text | 1,360 |
| `.data.rel.ro` | vtable | 255 |
| `.data.rel.ro` | panic `Location` | 155 |
| `.data.rel.ro` | pointer table, for example format pieces | 165 |
| `.data` | other | 4 |

The vtables point to 200 distinct methods and 37 distinct drop functions. 66 of the methods are among the 1,228 input
functions.

## Who owns the slot targets

[slots.tsv](slots.tsv) has one row per vtable slot (305 slots, 237 distinct targets) with the registry owner of its
target when the table was written (`slots.py --write`). The replay checks the slot and target columns against
`data.tsv`; the owner column is a snapshot and later registry changes are only counted on stderr.
Output: [slots.log](slots.log).

| Owner of the slot target (snapshot) | Distinct targets |
| --- | ---: |
| registered library code (`dependency`; foundation 123, storage 4, action-wire 1) | 128 |
| registered orderbook | 66 |
| registered other first-party (assets 10, foundation 4, action-wire 3, l1-shared 2, risk 2, bridge 1, consensus 1) | 23 |
| no registered window | 20 |

230 of the 255 vtables have every slot on a registered window. That compares the code the slots point to, not the
vtable words themselves; no vtable is compared with a rebuilt one here. None of the 20 open targets is in the orderbook
work list (the six `L1Map` `Debug` targets named in the previous version are now registered). 14 sit in other workers’
lists (rust-core 6, action-wire 3, foundation 2, vendored-crates 2, abci 1) and 6 in none (0x22f4740, 0x23206f0,
0x23209b0, 0x2453a40, 0x25fe560, 0x2e30500). The list membership is a one-off join with the part lists, not part of the
replay.

## How a vtable is recognised

A row counts as a vtable when the first word is zero or a relocated pointer to an FDE start, the next two words are an
unrelocated size and a power-of-two alignment that divides it, and the fourth word points to an FDE start. Methods are
read until a slot is not such a pointer, another referenced address begins, or a new vtable header fits. A table that
no listed function refers to directly can therefore not extend the one before it by more than that check allows.
Method lists are an upper bound, not a proven trait size.

## Limits

Only RIP-relative `lea` operands and GOT loads are collected. Direct loads such as `movaps xmm0, [rip+x]` and
data reached through other data are missing. The size of each `.rodata` item is unknown.

## Reproduce

```sh
python3 research/work-items/RE-006-i3915-orderbook-data-inventory/data.py
python3 research/work-items/RE-006-i3915-orderbook-data-inventory/slots.py
python3 tools/run_tests.py --only test_orderbook_i3915_data_inventory_115.py
```

Needs Capstone 5.0.7. The test also feeds five damaged headers to the recogniser, and each is refused.
Output: [offline.log](offline.log).

## Next

Compare vtable words (size, align, drop and method order)
with the ones emitted by the packets that match their users.
