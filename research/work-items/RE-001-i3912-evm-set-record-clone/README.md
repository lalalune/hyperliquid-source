# RE-001 · issue 3912 · evm set record clone at 0x3ec4290

Linux x86-64 hl-node 115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
ELF virtual addresses. Static analysis only; the node was read, never run.

## Result

0x3ec4290..0x3ec43cf (319 bytes) matches the linked clone_record of the probe outside its
eight relocation fields: 287/287 non-relocation bytes equal, 287/319 raw, not raw-equal in
full. Every field reaches the same thing on both sides (decoded from the linked probe and the
node): the string "Hash table capacity overflow", the panic Location
/rust/deps/hashbrown-0.16.1/src/raw/mod.rs:37:40 (compared by contents), the 16-byte EMPTY
control group, and the GOT entries of core::panicking::panic_fmt, _rjem_malloc, _rjem_mallocx,
memcpy and alloc::alloc::handle_alloc_error. Registered once as component evm (window
node115-i3912-evm-set-record-clone-3ec4290). It was on the action-wire-p03 part list only by
address proximity.

## Observations

- FDE [0x3ec4290, 0x3ec43cf), no LSDA. Direct calls at 0x387995c, 0x38be4b4 and 0x38be84c,
  in 0x3879900, 0x38be4a0 and 0x38be800; the owner table (RE-001-node115-function-owners)
  gives all three lead component:evm.
- The body reads a hash table at +0..+0x20 of its argument and an 8-byte word at +0x20, and
  writes the word first, then the table: a derived Clone that clones a u64 field before the
  set. Buckets are 20 bytes and copied with two memcpy calls (Copy specialization of the std
  hashbrown RawTable clone, inlined).
- No other 319-byte .text FDE has the same bytes outside the eight fields (scan during this work;
  not part of replay.py).

## Interpretation and limits

harness/l/src/lib.rs declares SetRecord { x: u64, set: HashSet<[u8; 20], BuildHasherDefault<_>> }.
The field names, the key type (any 20-byte Copy type gives this code) and the zero-sized
hasher are inferred; a set with an 8-byte hasher instead gives the same size but a different
register assignment and store order (exploration, not part of this packet). The code is
mostly std hashbrown inlined into a derived Clone; the record type is attributed to evm by
its callers only.

Build: rustc 1.95.0, cargo release profile with lto thin, opt-level 3, overflow checks,
tikv-jemallocator 0.6.0 (tikv-jemalloc-sys 0.6.1+5.3.0-1-ge13ca993e8ccb9ba9847cc330696e02839f328f7)
as global allocator, CARGO_INCREMENTAL=0. The record must be the only user of this RawTable
clone instance in the probe crate, otherwise the table clone stays out of line.

## Reproduce

    d=research/work-items/RE-001-i3912-evm-set-record-clone
    python3 $d/replay.py --check "${TMPDIR:-/tmp}/set-record" > /tmp/out.log; tail -n +5 $d/offline.log | diff - /tmp/out.log
    (cd $d && sha256sum -c MANIFEST.sha256)

replay.py checks the target digest, FDE and the three call sites, builds the harness offline,
resolves every field, and rejects all 319 one-byte flips and the truncation of the node body.
