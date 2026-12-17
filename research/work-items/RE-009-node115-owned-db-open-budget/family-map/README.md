# RE-009 storage #3910 · Duplicate family handles in named open

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base fa94528ca753f29da127b2be2c86f8767b15156e. Independent MIT Rust
in src/node115-owned-db-open/family.rs, unchanged Cargo.lock.

## Evidence

Change types: non-ui

Proof of change: Previously the caller stopped at validated handles.
map_families now clones keys and inserts each paired word while call
buffers are live. Raw collection remains available. The zero DB word
is still possible here.

ELF VAs 0x3d5f6f4..0x3d5f7c7 walk 64-byte descriptors and eight-byte
handles. Name pointer and length are +48 and +56. Nonempty names are
copied and empty strings use pointer 1. RDX supplies the handle to
0x3901200 at 0x3d5f7a2. The caller ignores its return. Inside that
418-byte FDE memcmp compares the common prefix, length breaks ties,
and positive comparisons advance by 24 bytes. Equality at 0x39012bb
disposes of the incoming key allocation if present and exchanges
the value at node+0x110+8*index, returning the previous word in RDX.
The vacant path calls 0x3706690. Thus repeated names retain the first
key and final word. No disposal of a displaced native word is inferred.

Test results: 3913/3913 at opt levels 0 and 3. The static oracle uses
ordered flat slots for the observed comparison and replacement rules,
assuming ordinary vacant insertion (RE-002-node115-btree-entry-link).
All sequences of length 1..5 over five names include prefixes, empty
and UTF-8, plus larger reversed repeats and missing-first controls.
Five operand mutations rejected. Cargo 18/18.

Runtime logs: offline.log includes instructions, FDE hashes, raw
differences and comparison counts. The existing RE-002 zforks wave4
insert object agrees at 406/418 positions, 418/418 after applying
its three recorded four-byte relocations to observed destinations
(memcmp GOT, release GOT resolving to 0x635de30, vacant helper verified
against linked-code.bin). No masks. This checks consistency using
known placements, without independent prediction or new registration.
A standalone exploratory rustc -O wrapper inlined a different extent
(3382 bytes). No byte identity claimed for the new Rust.

## Reproduce

Repository root, work/index, Python 3.12.3, Capstone 5.0.7, binutils
2.42, rustc 1.95.0. Only offline synthetic probes execute.

```sh
p=research/work-items/RE-009-node115-owned-db-open-budget/family-map
python3 "$p/replay.py" | diff - "$p/offline.log"
cargo test --offline --locked --manifest-path src/node115-owned-db-open/Cargo.toml
python3 -m unittest discover -s tests -p test_owned_db_open_budget_115.py
```

Real duplicate acceptance by RocksDB, physical tree splits, allocator
and unwind equivalence remain open. No gate requested. Next follow
descriptor cleanup and the saved DB pointer on the null branch.
