# RE-011 #3918 · transient journal to inner slot insertion

evm Linux x86-64 node #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 8c830594bbae08fca92741c0949bf96b2f170e16. MIT. Previous reserve.rs
d1d4ce58859d47e2b727433e154f9decb5af642b36017689855d5ebbb4e7b0d4
ended at the reservation. The new image model prepares the three inner
insert inputs from a decoded journal and initialized seed state. Updated
the address-growth-i3918 live source digest after identical replay.

## Reproduce

Repository root, work/ present, cached physical Cargo.lock. offline.log
includes tool versions. Only independent Rust executed.

```sh
s=src/node115-transient-rollback-branches
r=research/work-items/RE-011-node115-transient-rollback-branches
p=$r/slot-handoff-i3918
python3 "$p/replay.py" >work/handoff.log
cmp work/handoff.log "$p/offline.log"
for d in address-growth compact rehash-unwind bucket-release; do
 python3 "$r/$d-i3918/replay.py" >work/old.log
 cmp work/old.log "$r/$d-i3918/offline.log"
done
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
```

## Evidence

The focused ranges in offline.log are within ELF VA FDE
[0x5be3400,0x5be3b49). Code offsets subtract 4096. At 0x5be37c8 the
return buffer is RSP. On a miss its first word holds the table pointer
(0x5be1f87 in seeded-entry-i3918). After updating FS-relative -0x578,
two loads at 0x5be3857 and 0x5be3863 assemble 32 bytes at RSP+4.
Their source is 0x64bf8c8 (file offset minus 8192), all zero on disk.
R_X86_64_RELATIVE makes its first word load bias plus 0x450150,
a 16-byte all-FF sentinel. The loads at 0x5be38e8 and 0x5be38ed
start at RSP and RSP+16. With the final dword from RSP+32 they
copy 36 bytes to row+20, retaining four pointer bytes before the
header. Treat these as padding, excluded from address equality.
The folded seed lands at +56. The previous tag low bit debits growth,
so a deleted bucket costs zero. The count increments once.

Hits load the returned end pointer at 0x5be3a13. Both paths subtract
40 from that end. The call at 0x5be3a2c reaches [0x5be1fd0,0x5be222b)
with RSI pointing to row+24, RDX to key and RCX to old value.

## Implementation and comparison

Two rustc -O builds replay seeded-entry and compare dispersed and
single-cluster journals against hashbrown 0.17.2 bucket positions.
The fixture derives 120 TLS and header vectors from the ELF immediates,
relocation and synthetic addresses. All occupied row bytes and tags,
item counts and growth are checked after each operation. Per build,
240 vacancies and 240 hits feed the physical Rust restore_slot,
checking displaced words. Also 240 zero skips, 14 allocations, two
failed first allocations before TLS and one tombstone reuse.
All five corruptions in offline.log fail. tests.log covers both
crates and earlier evidence. Shared README.md drift prevented
catalogue-check at the base revision.

The test keeps slot storage separately and writes synthetic owned
headers after first insert. The model stops at the call and skips
the separate zero erase, initialization contention and native failure
handlers. No captured execution, byte claim, registration or gate.
Next reconstruct inner allocation and bucket effects directly from
the returned header and key with the slot writer.
