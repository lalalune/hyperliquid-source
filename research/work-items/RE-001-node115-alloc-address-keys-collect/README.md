# RE-001 node 115: two Vec<[u8; 20]>::from_iter address collects (0x5ba1dd0, 0x5b885c0)

Target: Linux x86-64 node 115 (artifacts/node/115/hl-node, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301).
Static analysis only: the captured binary is read, never executed.

## Result

Both functions compare **relocation-qualified** with bodies compiled from source by rustc 1.95.0 (first build of probe/):
every byte outside relocation fields is equal. Relocation fields are masked in the comparison; their destinations are
then resolved from the node binary and listed in windows.json (every direct callee lands on a registered window).

| window | extent | bytes | raw-equal | component / dependency |
|---|---|---:|---:|---|
| node115-address-keys-collect-5ba1dd0 | 0x5ba1dd0..0x5ba2232 | 1122 | 1067 | foundation / rust-alloc |
| node115-address-keys-collect-5b885c0 | 0x5b885c0..0x5b88841 | 641 | 593 | exchange / rust-alloc |

No other complete .text FDE in node 115 has either body (build.py --match scans all of them).

## What each function is (observations from node 115, then the source that reproduces them)

- **0x5ba1dd0**: takes a 0x48-byte iterator by pointer; tag 2 at +0 selects a VecDeque arm (32-byte rows, key = first
  20 bytes, len at +0x20), otherwise a btree_map::IntoIter arm (dying_next 0x51dcbd0, key at node+0x60+idx*20, so the
  value is 8 bytes). Capacity = max(4, lower size hint + 1) times 20 bytes. Source: L1Map<[u8; 20], u64>::into_iter()
  mapped to the key and collected; SpecFromIter with SpecFromIterNested inlined. Its only caller is 0x5345da0
  (BTreeSet<[u8; 20]>::from_iter, registered as node115-dcopy-5345da0), reached from 0x5b2aa70, which is called through
  GOT 0x64e5bf0 from many places (0x24b8122, 0x2ae6f81, 0x2af7272, 0x2cb2781, 0x4d56ecb, ...). Owner not established, so
  it is registered under foundation with dependency rust-alloc.
- **0x5b885c0**: btree IntoIter only (dying_next 0x51e2f00); each key slot is 48 bytes; the loop stops when the
  dword at +0 of the slot is 2 (the None niche of the key's Option-like field) and copies 20 bytes from +0x18. Source:
  BTreeSet<Key48>::into_iter().map(|k| k.addr) collected. **Key48 is a stand-in**: five different 48-byte Copy key
  layouts with a two-value tag at +0 and the address at +0x18 all gave this body in a scratch probe (not committed), so
  the concrete key type is not established. Callers: 0x53471d0 and 0x5348fa0 (BTreeSet<[u8; 20]>::from_iter copies,
  registered dcopy windows), called from 0x54cfa90 and 0x54d57b0, whose panic locations name
  l1/src/exchange/impl_global.rs (and l1/src/dex_registry/*, l1/src/qtys/*, l1/src/books.rs). Registered under exchange
  with dependency rust-alloc.

## Build

probe/ is a standalone crate (MIT): cargo +1.95.0 build --release --locked --offline, thin LTO, opt-level 3,
overflow checks, codegen-units 16, tikv-jemallocator 0.6.0 (vendored paths), RUSTFLAGS -C save-temps
-C symbol-mangling-version=v0 (v0 names carry the generic arguments, which picks each body by its iterator type).

    python3 research/work-items/RE-001-node115-alloc-address-keys-collect/build.py --build --match
    python3 research/work-items/RE-001-node115-alloc-address-keys-collect/build.py --units-control
    python3 research/work-items/RE-001-node115-alloc-address-keys-collect/variants.py
    python3 -m unittest tests/test_address_keys_collect_115.py

offline.log holds the raw output of these commands, including the negative controls.

## Unknowns

- The concrete key type of 0x5b885c0 and the value type of 0x5ba1dd0 (any 8-byte type without drop glue fits).
- The owner of 0x5ba1dd0 (callers of 0x5b2aa70 not traced here).
