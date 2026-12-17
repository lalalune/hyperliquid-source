# RE-006 #3915: data and vtables the named orderbook functions refer to

- Component: `orderbook`. Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.
- Claim status: observation for addresses, sections, relocations and reference counts. Inference for the kind
  `vtable`, which rests on word layout. No data is compared with rebuilt data, and no window or gate changes.

## Question

Which data must be reproduced along with the 711 functions that the
[ownership inventory](../RE-006-i3915-orderbook-ownership-inventory/README.md) names as orderbook?

## Result

The functions refer to 1,111 distinct data addresses. [data.tsv](data.tsv) has one row for each, with the number of
functions that use it.

| Section | Kind | Addresses |
| --- | --- | ---: |
| `.rodata` | constant or text | 728 |
| `.data.rel.ro` | vtable | 183 |
| `.data.rel.ro` | panic `Location` | 115 |
| `.data.rel.ro` | pointer table, for example format pieces | 81 |
| `.data` | other | 4 |

The vtables point to 154 distinct methods and 35 distinct drop functions. Only 39 of the methods are among the 711
named functions, so most vtable targets still need an owner or belong to library code.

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
python3 tools/run_tests.py --only test_orderbook_i3915_data_inventory_115.py
```

Needs Capstone 5.0.7. The test also feeds five damaged headers to the recogniser, and each is refused.
Output: [offline.log](offline.log).

## Next

Compare the 183 vtables with the ones emitted by the packets that already match their users, starting with the 39
methods that are named here.
