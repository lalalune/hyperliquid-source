# RE-001 · L1Map values collect into Vec<u64> through an out-of-crate callee (0x5b89cf0, 0x23659e0)

- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Component: `action-dispatch`, dependency `rust-alloc` (the compared function is an alloc generic over the
  foundation L1Map iterator). Basis: all four direct callers lie between registered action-dispatch windows
  (agent_send_asset handlers at 0x2c33240 / 0x5576840 and the 0x50-byte item steps at 0x2c32660 / 0x5575080);
  this is address proximity, not a proven owner. Allocated from the rust-alloc part list p02 (shape 42fdcfd9d5,
  issue 11390).
- Question: which source gives the two 974-byte collectors at `0x5b89cf0` and `0x23659e0`?

## Result

`verify.py --write` builds `callee.rs` and `probe.rs` as rlibs and links them into a small executable with ThinLTO.
The compiled `<Vec<T> as SpecFromIterNested<T, I>>::from_iter` equals both complete #115 FDEs outside its 10
relocation fields: 0 non-relocation differences, raw-equal 942/974 and 936/974 (1,948 bytes in all).
`offline.log` has the commands and every number.

The build needs `-Cllvm-args=-inline-threshold=100`. The default threshold gives a 1,412-byte collector:
ThinLTO imports `btree_map::Iter::next` and inlines it into the loop, while #115 calls it out of line twice.
The node's `next` copies are 543 bytes; this flag stands in for whatever kept them out of line in the node build.
It is the same recipe as `RE-001-node115-dex-map-key-collect`. Controls in `offline.log`: 4 units with the flag
give the same body, 1 unit inlines the collector into `values_collect`.

## Observations

- Iterator (0x58 bytes): the L1Map `Iter` (tag 2 = ring with two spans of 0xd0-byte rows, value at +0x18;
  otherwise `btree_map::Iter`, length at +0x40), then two captured references at +0x48 and +0x50.
  Each item is checked twice for `None` (pair, then value), which matches `.map(|(_, v)| v)` followed by a
  second `map`.
- The callee is reached through GOT slot `0x64e5070` (RELATIVE `0x44ab020`) with the value pointer and
  pointers to copies of a 20-byte and a 24-byte argument. It returns 8 bytes (Vec stride 8, align 8).
- Tree nodes: `next` at `0x513a740` / `0x2390bf0` read the length at +0x8ce and parent index at +0x8cc:
  8 + 11 x 20 + 11 x 184, so a 20-byte key and an 8-aligned 184-byte value.
- Callers: `0x5b89cf0` from `0x5575680` and `0x5575f60`; `0x23659e0` from `0x2b80e80` and `0x2c32960`
  (all unregistered). The other relocations reach the shared reserve (`0x5963a10` / `0x231e050`), the
  jemalloc slots, `handle_error` and `_Unwind_Resume`.

## Inference and stand-ins

- `Address`, `V184`, `A20`, `B24` and the body of `g` are layout stand-ins; only their sizes, alignment and the
  signature of `g` reach the compared code. `0x44ab020` looks up an `L1Map<[u8; 20], _>` held at value +0x50
  (neg/jo on the ring capacity, 20-byte bcmp), so A20 is probably an address; this is not established.
- The relocation fields are masked and bound to the node destinations listed in `offline.log`; nothing in the
  body was filled from #115.

## Not established

- The real value, argument and callee types; the owner of the callers beyond address proximity.
- Why #115 keeps `Iter::next` out of line at the default inline threshold.

## Reproduce

    python3 research/work-items/RE-001-node115-l1map-values-collect-v184/verify.py
    python3 research/work-items/RE-001-node115-l1map-values-collect-v184/verify.py --build
