# RE-011 #3918 · inner transient slot allocation and replacement

evm Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ae62cc0d2ab23632ba94ab1ded44ef1940450a32. MIT. Previously
reserve.rs (e413f3f1a9d1f7b375a76524e870a780146f2dbc11f8ff2fe2228761beeb7107)
stopped at the inner call. SlotWrite now consumes the actual initialized
header and writes the resulting control address, mask, growth and length.
The address-growth live digest tracks the replayed source.

## Reproduce

From root with work/ present, cached physical Cargo.lock dependencies,
tool versions in offline.log. Only independently built Rust ran.

```sh
s=src/node115-transient-rollback-branches
r=research/work-items/RE-011-node115-transient-rollback-branches
for x in slot-handoff address-growth compact rehash-unwind bucket-release slot-image; do
 python3 "$r/$x-i3918/replay.py" >work/$x.log
 cmp work/$x.log "$r/$x-i3918/offline.log"
done
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
```

## Evidence

Full ELF VA FDE disassembly in offline.log, file offsets subtract 4096.
Journal call 0x5be3a2c selects [0x5be1fd0,0x5be222b). The two products
through 0x5be200d fold lanes 0 and 1 with header+32 and shared word,
then mix lanes 2 and 3 using that same shared word. Zero growth at
0x5be2010 branches before lookup to the GOT call 0x5be2200. RELATIVE
binds it to [0x5be12a0,0x5be16db). The half-capacity comparison,
64-byte stride, extra 16 controls, null drop callback and direct writer
0x5be151a support sharing the outer growth code for infallible hashes.
Only a miss charges the old tag low bit at 0x5be2165. Replacement
returns the previous high 32 bytes of a bucket. The model splits lookup
and vacancy scans, preserving effects for valid stable tables.

## Comparison and limits

Two rustc -O builds. Per build 320 inserts and 320 replacements from
decoded records against locked hashbrown 0.17.2 HashTable and foldhash
0.2.0 with the first target-derived TLS vector in slot-handoff. For
each operation check all occupied rows by bucket index, every control,
five header words, displaced value and any release. Both dispersed and
wrapped cluster cases force six grows on hits plus initial allocation.
All 14 allocation refusals leave the header unchanged before retry.
Four corruptions rejected per build. Earlier replays identical, 21 Rust
tests in tests.log. Synthetic addresses, valid images and initialized
seeds only. Failure is surfaced instead of invoking native handlers.
No new byte registration or gate. Next join zero erasure to these same
images and test in-place rehash after tombstone accumulation.
