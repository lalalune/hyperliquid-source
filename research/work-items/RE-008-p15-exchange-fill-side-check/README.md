# RE-008-p15: exchange fill-index side check 0x369b360 (issue 11389)

Matches node #115 0x369b360..0x369b648 (744 B, one complete FDE): the compiled harness body is equal outside
its 48 unplaced relocation bytes (0 differing bytes, 4 of 4 read-only constants equal, `offline.log`). The
relocation fields were left zero in the build and are masked; none were filled from #115.

## Observations (from #115)
- Owner: `component:exchange` in RE-001-node115-function-owners/owners.tsv.gz. Eight callers in
  action-dispatch code reach it through GOT slot 0x64e7180 (for example 0x2a84b9d, 0x55885a4).
- Arguments: rdi = self, rsi = 20-byte address by pointer, rdx = key (u64), cl = side (bool); returns bool.
- self+0x88 is the same two-level map that 0x369b650 (RE-008-p15-exchange-fill-index) writes: an
  address-keyed L1Map whose first word is i64::MIN for the BTreeMap form (root +0x90, height +0x98; keys
  compared with memcmp through GOT 0x64dfb50) and otherwise a VecDeque of 80-byte rows searched by
  0x4555250. The value (56 bytes) is an L1Map<u64, 32-byte slot> searched inline as a BTreeMap or through
  0x455b7b0 (key passed by reference from a stack slot written just before the call).
- A miss falls back to the shared empty map 0x64fb8b0 whose Once state is at +0x38 (0x64fb8e8); the Once is
  forced on every path, hit or miss, as in 0x369a210 (RE-001-i3925-vaults-amount-lookup).
- Result: true when the inner key is absent, else `slot[16 * !side + 8] == 0`.

## Source shape that gives the same bytes (harness/ex/src/lib.rs, `Registry::is_unset`)
- `self.by_addr.get(addr).map_or(&*EMPTY, |v| v)` then `m.get(&{ key }).map_or(true, |s| ...)`.
  The temporary `&{ key }` matters: `m.get(&key)` stores the key to its stack slot on entry and grows the
  frame; a by-value `get(k: K)` for the inner map moves the constant `true` out of the return register.
- The ring search is an `inline(never)` inherent method of the generic map in its own module (padded with
  filler functions so it lands in another codegen unit). Its users must not be `pub`: with `pub` types and
  method the two search calls are emitted through the GOT, while #115 calls them directly.
- These probe variants were run during development and are not part of offline.log.
- Only the caller is registered; 0x4555250 and 0x455b7b0 are registered elsewhere.

## Unknowns
- Real type and field names (stand-ins: Registry, Slot, Addr, L1Map, Store). Why #115 reaches this function
  through the GOT while its own callees are direct calls is not established.

## Reproduce
See `offline.log` (cargo +1.95.0 build of `harness/`, then `python3 compare.py --build DIR --write`).
`python3 compare.py` checks the stored result; `--register` writes
`research/byte-windows/exchange-fill-side-check-p15.json`.
