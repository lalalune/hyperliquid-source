# RE-001-node115-fx-rehash-alert: std HashMap reserve_rehash 0x1556cb0 of the node115-base alert table

Component: foundation, dependency rust-std (upstream code; not first-party credit). Found on the l1-shared-p01 part
list ([#3914](https://github.com/lalalune/hyperliquid-source/issues/3914)) by address proximity. Linux x86-64 node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. The target was never executed.

## Result

The complete FDE `0x1556cb0..0x155725c` (1,452 B) equals a rebuilt `hashbrown::raw::RawTable<T>::reserve_rehash`
(std 1.95.0, sysroot hashbrown 0.16.1) with the rustc-hash 2.x `FxBuildHasher` inlined, for a `(&str, u32)` key and a
56-byte value that starts with a `String` (80-byte buckets): 1,412 bytes equal outside 10 operands (`offline.log`).
All 1,452 single-byte flips of the target and all 10 operand omissions are rejected.

The packet is a copy of RE-001-i3917-std-fxhash-reserve-rehash (bridge-p01) with a seventh table `a7`/`e7`
(`(S, u32)` key, `V4 { s: String, r: [u64; 4] }`) added to its probe; only that body is compared here. Build and
check method are unchanged: `share-generics.sh` exports the lk instances in one codegen unit, `verify.py --build`
compiles twice offline and locked.

## Observations

- GOT slot `0x64e1138` holds `0x1556cb0` (`R_X86_64_RELATIVE`); the only reference to that slot is the entry
  `0x1554dc0` (already registered, packet RE-002-node115-alert-entry), the `FxHashMap<CodeLocation, V>` of the
  error-alert logger `0x1509b70`.
- The in-place path passes the hasher closure `0x155bf30` (registered: FxHasher over `(&str, u32)`, 80-B buckets)
  and the drop `0x154d250`, which frees a `String` at element offset +0x18, i.e. the first value field.
- The alert-entry packet models its value as a 56-byte struct without a `String`; the entry body does not depend
  on the value drop, but this reserve_rehash does, and the `String`-first stand-in is what matches.

## Method note

Operand destinations (GOT slots, called functions, Location bytes) are read from #115 and checked for consistency
(one destination per symbol, Location file/line/column, constant bytes), as in the source packet; they are not
predicted by a link. The non-operand bytes come from the compiler.

## Unknowns

- The real value type of the alert table (56 bytes, `String` first) is not recovered.

## Check

    python3 research/work-items/RE-001-node115-fx-rehash-alert/verify.py
    python3 research/work-items/RE-001-node115-fx-rehash-alert/verify.py --build
