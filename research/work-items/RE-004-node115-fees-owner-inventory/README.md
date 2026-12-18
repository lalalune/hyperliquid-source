# RE-004 node 115 fees owner inventory (issue 3913)

Target: `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Addresses are ELF virtual addresses.

Question: which unregistered functions does the binary itself tie to the fees
component? Earlier lists used address proximity.

## Result

Counts are from the registry at the time of `offline.log`. Later registrations lower them.

| Class | Evidence | Functions | Bytes |
| --- | --- | ---: | ---: |
| registered | first-party fees windows | 301 | 228,709 |
| fees-direct | loads a fees panic Location or a fees serde type name | 26 | 186,528 |
| fees-core | FeeTracker method listed in `RE-004-node115-fees-closure` | 4 | 11,144 |
| fees-struct-writer | loads nine FeeTracker field keys (`0x56795d0`) | 1 | 1,466 |
| fees-field-root | called right after a FeeTracker key is loaded | 5 | 10,827 |
| fees-exclusive | every caller found is already in the fees set | 203 | 254,511 |
| other | loads a type name or source path of another module | 6 | 12,758 |
| open | no decisive evidence either way | 41 | 28,347 |

- The proximity list (`leads.txt`) has 89 functions. 80 of them are still unregistered:
  33 land in a fees class, 6 point to another module and 41 stay open.
- 206 functions in the fees classes were not on that list. Most are decoder and
  serializer code under FeeTracker and FeeSchedule.
- `0x56795d0` (1,466 bytes) is a third copy of the FeeTracker serializer. It has the
  FeeSchedule serializer inlined.
- The registry holds 218 windows (207,803 bytes) under other components that only
  fees code calls. 186 are foundation L1Map and codec bodies. `records.json` lists
  them under `review`. Being called only from fees does not by itself make the
  label wrong.

## Method

1. `inventory.py` scans every byte of `.text` for rel32 calls and jumps, GOT calls and
   RIP-relative `lea` and `mov`. Misaligned hits can only add callers, so the
   fees-exclusive class can be too small but not too large for that reason.
   A function whose address also sits in a slot that no code loads directly, such as a
   vtable entry, is left out of that class.
2. Type names come from the `struct X with N elements` pairs and from the
   `expecting` entry (offset 0x18) of serde `Expected` vtables.
3. `seeds.json` lists the hand-picked starting points. The script checks each key and
   call target against the image.
4. Two registered windows are kept out of the starting set. `0x54c6a10` and
   `0x54c6c90` lead to the order-placement bucket, so their fees label needs review.

## Limits

- This is a lower bound. Functions reached through vtables are left out, and code
  inlined into other components is not counted.
- fees-exclusive functions can be generic library code instantiated with fees types.
  Each needs its `dependency` tag decided when it is matched.
- An other-module path can come from an inlined accessor. It is a lead for the owner.
- Because of the open class and these limits, `total_function_windows` stays null and
  the identity gate stays false.

## Replay

    python3 -B research/work-items/RE-004-node115-fees-owner-inventory/inventory.py
    python3 tools/run_tests.py --only test_fees_owner_inventory_115.py
