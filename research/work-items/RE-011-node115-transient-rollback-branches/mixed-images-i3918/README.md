# RE-011 #3918 · mixed transient address relocation

Component evm. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base adb989ec674a60494ec2637abdc4669de2c66922 required a caller to supply
the correct allocation after every move. Independent MIT reserve.rs
309c032bdd944c00f721254372afa7a509fd9dbf80de384ce4e76c478608ce92
becomes 27accd6bb098700923ed944cceb2e9e74c82c6be57c3af5cccbe3db8de0c16c3.
Address-growth manifest tracks the replayed live source.

## Reproduce

From root with work/ and cached physical Cargo.lock packages. Tool
versions in offline.log. Only independent Rust executes.

```bash
s=src/node115-transient-rollback-branches
d=research/work-items/RE-011-node115-transient-rollback-branches
python3 "$d/mixed-images-i3918/replay.py"
set -e
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
for x in address-growth compact rehash-unwind bucket-release slot-image slot-erase; do
 python3 "$d/$x-i3918/replay.py" >work/$x.log 2>work/$x.err
 cmp work/$x.log "$d/$x-i3918/offline.log"
 echo "$x identical"
done
```

## Target and comparison

ELF code offsets subtract 0x1000. offline.log pins both FDEs and
the three journal calls. In outer migration 0x5be19f2..0x5be1a1b four
vectors preserve the whole row. Thus even when a bucket moves, +24
is still the same control pointer and +56 the same seed. After
0x5be37c8 selects the entry, 0x5be3a18 subtracts 40 from bucket end,
then 0x5be3a2c calls the inner writer. For erasure 0x5be3a0c takes the
other path. See slot-handoff and slot-erase for the individual callees.

TransientImages::apply follows that control word, rekeys on inner growth
and ignores displaced words. Its BTreeMap simulates pointer resolution.
Only initialized shared seed and valid images with unique synthetic
allocations are covered. Failure injection exposes intermediate state
for retries without modeling native panic or allocator behavior.

Two rustc -O builds use the prior handoff seed inputs. Each compares
39 rounds over 64 addresses against physical::rollback_transient_record
(hashbrown 0.17.2). Identical keys across addresses, differing old values,
erase to empty, reinsert, replace and misses exercise identity. Check all
occupied payloads, header words, address counts and outstanding allocation
sets after each record. The reference has independent process seeds,
so its bucket indices are excluded. No code masks or registration.

## Results and limits

Per build 2,496 successful applications, six outer allocations, 73
changed bucket indices, 262 total allocations, 197 releases and 52
injected retries. Controls corrupt the transferred seed, skip erase,
lose a live image on failed growth or corrupt its pointer. An initial
failure-control run trapped at the subsequent lookup. The differential
now checks every pointer immediately on failure, before retry.
An initial duplicate sentinel literal also tripped the old mutation
selector. A single constant retains the original control. No gate.
Next bind the reverse suffix at 0x2971136 to this owner.
