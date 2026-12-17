# RE-010 #3925 vaults — both address probes before weight conversion

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301
on 4c8a69f8e1cf048999fcf0dd8b3ec53d1bc1ea48.

## Evidence

Change types: non-ui

Proof of change: Previously both multi-entry probes returned supplied
positions in the amount harness. This replay removes both hooks and
statically follows IndexMap get through hashing and the actual raw
table bodies. Independent AddressIndex in src/node115-vault-weight-update/amount.rs
takes a hash callback and logical slices. It checks all tag candidates
in a group before testing for empty, ignores deleted lanes, advances by
16 then 32 and wraps the bucket index. A bad candidate panics before key
comparison. No table creation or mutation is modeled.

Runtime logs: offline.log contains complete ELF VA FDE disassembly with
bytes for both callers [0x4716be0,0x4716cb6), [0x4716cc0,0x4716d8d)
and callees [0x3ee6740,0x3ee687c), [0x3ee69c0,0x3ee6aec).
The latter return a pointer one word above the index or null. Callers
select row starts with strides 152 and 112. Keys begin at 128 and 88.
The intervening word's cached-hash role is inferred from IndexMap.
Both use 0x4717440. These are existing dependency windows. No new
byte comparison, normalization, registration or gate requested.

Test results: 896/896 outputs per rustc optimization level 0 and 3.
Synthetic groups include tag collisions, wrap, deleted and empty bytes,
a hit after an empty lane, a wrong tag, bounds before a hit and a bad
index after a hit. Some intentionally violate insertion invariants.
The panic slot is intercepted and checked for index and length 20.
Fixed step, deleted termination and truncated key Rust mutations differ
on 256, 256 and 628 cases. tests.log includes prior replay summaries.
The bounded Rust traversal rejects exhausted tables defensively. No
target claim for malformed tables without an empty lane, impossible
pointer sizes, allocator behavior or unwind. No captured execution.

## Reproduce

From repository root with versions and source hashes in tests.log.
Use this revision for exact source, as the weight implementation evolves.

```sh
export PYTHONPATH=tools
p=research/work-items/RE-001-node115-vault-weight-update
s=src/node115-vault-weight-update
python3 -B $p/address-probes/replay.py | sed 's/ *$//' | diff - $p/address-probes/offline.log
for r in third-default held-default base-default amount-sequence; do python3 -B $p/$r/replay.py; done
cargo test --offline --locked --manifest-path $s/Cargo.toml
cargo test --offline --locked --release --manifest-path $s/Cargo.toml
sha256sum -c $p/address-probes/MANIFEST.sha256
```

Next connect both keyed projections through the amount caller and its
eager defaults. This replay supplies the Rust hash and compares row
selection only.
