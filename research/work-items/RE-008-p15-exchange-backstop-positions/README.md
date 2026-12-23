# RE-008-p15: exchange backstop positions lookup 0x3699410 (issue 11389)

Matches node #115 0x3699410..0x3699613 (515 B, one complete FDE): the compiled harness body is equal outside
its 52 unplaced relocation bytes (0 differing bytes, 5 of 5 read-only constants equal, `offline.log`). The
relocation fields were left zero in the build and are masked; none were filled from #115.

## Observations (from #115)
- Owner: `component:exchange` in RE-001-node115-function-owners/owners.tsv.gz. Role from
  RE-010-node115-backstop-trading and `src/exchange/src/backstop_trading.rs`: it values the positions of the
  borrow-lend backstop account by calling `holdings` 0x3693570.
- Arguments: rdi = result (sret), rsi = self. The key [0xbb; 20] is built on the stack from the 16-byte
  constant at 0x4518f0 plus an immediate 0xbbbbbbbb.
- self+0x88 is the address-keyed L1Map also read by 0x369b360 and written by 0x369b650: BTreeMap form when
  the first word is i64::MIN (keys compared with memcmp through GOT 0x64dfb50), otherwise a ring searched by
  0x4555250. A miss uses the shared empty map 0x64fb8b0 (Once state 0x64fb8e8); the Once check is emitted on
  all three paths, hit or miss, as in 0x369a210 and 0x369b360.
- The result is `holdings(positions, &self+0x58)`, called through GOT slot 0x64e6d28 (RELATIVE to 0x3693570).

## Source shape that gives the same bytes (harness/ex/src/lib.rs, `Registry::backstop`)
- `let key = Addr([0xbb; 20]); let m = self.by_addr.get(&key).map_or(&*EMPTY, |v| v); holdings(m, &self.reserves)`,
  with the same L1Map stand-in as RE-008-p15-exchange-fill-side-check.
- `holdings` here is a stand-in body. It is `pub(crate)` with `no_mangle` only so that the call is emitted
  through the GOT as in #115; a `pub fn` in a `pub mod` also gives the GOT call but then turns the ring
  search call into a GOT call too, which #115 does not have. This probe variant was run during development and
  is not part of offline.log. The real 0x3693570 is presumably a public function of another module or crate.
- Only the caller is registered; 0x4555250 is registered elsewhere and 0x3693570 is not compared here.

## Unknowns
- Real type and field names (stand-ins: Registry, Slot, Reserve, Holding, Addr, L1Map, Store). The value
  types of self+0x58 and of the holdings result are taken from backstop_trading.rs and do not change the
  caller bytes.

## Reproduce
See `offline.log` (cargo +1.95.0 build of `harness/`, then `python3 compare.py --build DIR --write`).
`python3 compare.py` checks the stored result; `--register` writes
`research/byte-windows/exchange-backstop-positions-p15.json`.
