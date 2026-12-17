# RE-011 #3918 · checkpoint suffix to transient storage

Component evm. Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base aea6079668df25760c7b622cb593fcce8f5cff9e applied one decoded
record at a time without owning journal length, ordering or termination.
Independent MIT reserve.rs changes from
27accd6bb098700923ed944cceb2e9e74c82c6be57c3af5cccbe3db8de0c16c3 to
bb06b9b57a3aa4b93d20cdb41bbf7de62c1831af542e3832ec75db7eab444317.
Address-growth tracks the current source after replay.

## Reproduce

Repository root with work/ present and physical Cargo.lock packages
cached. Versions in offline.log. No captured execution.

```bash
s=src/node115-transient-rollback-branches
d=research/work-items/RE-011-node115-transient-rollback-branches
python3 "$d/checkpoint-images-i3918/replay.py"
set -e
for m in "$s/Cargo.toml" "$s/physical/Cargo.toml"; do
 cargo test --offline --locked --release --manifest-path "$m" -- --test-threads=1
 cargo fmt --manifest-path "$m" --check
 cargo clippy --offline --locked --manifest-path "$m" --all-targets -- -D warnings
done
for x in address-growth compact rehash-unwind bucket-release slot-image slot-erase mixed-images; do
 python3 "$d/$x-i3918/replay.py" >work/$x.log 2>work/$x.err
 cmp work/$x.log "$d/$x-i3918/offline.log"
 echo "$x identical"
done
```

## Static observations

offline.log contains both direct calls from 0x296eb7e and 0x296f08f
and the complete caller FDE [0x29710e0,0x29712bc). Subtract 4096 from
code VAs and zero from jump table VAs. After log handling, checkpoint
+8 at 0x2971136 is compared unsigned against S+40. A smaller cutoff
is published at 0x2971159 before walking from S+32 plus 88 times the
old length minus 88. The loop tests tag 12 before dispatch. It copies
the record to the stack and sets ECX from unsigned S+294 >= 3.
The indirect call at 0x29711f7 uses S+200 in RSI and S+240 in RDX.
0x2971195 loads the RELATIVE slot 0x64e6d68 targeting 0x5be3400.
Dispatch table entry 0x942270 selects 0x5be372b for tag 10. See
mixed-images-i3918 for the three downstream calls and allocation proof.
Previous payer-journal-checkpoint-owner and sstore-journaled-db work
establish this traversal separately. JournalImage::revert now passes
the selected records into the allocation-backed transient projection.

## Comparison and limitations

Python derives signed byte-counter visits from the pinned immediates.
Generate lengths 0..16, cutoffs 0..18, marker positions 0..16 (16
absent), specs 0, 2, 3 and 255, with and without first tag-8 failure.
Rust traverses a truncated logical journal over immutable storage.
Compare length, ordered callback records including padding, spec flag,
failure propagation and resulting storage against the separate physical
hashbrown path driven by expected visits. Records reuse three addresses
and two keys with zero-old and nonzero-old payloads.

Each of two rustc -O builds passed 43,928 cases including 40,608
transient calls, 16,972 callbacks, 6,732 injected faults and 31,524
live pair checks. Seven immediate mutations fail static checks. Five
Rust mutations per build fail on order, marker, flag, length or prefix.
The callback simulates other tags and its failure is a test boundary.
No native unwind, allocator, account update, log disposal, depth
or full owner equivalence claimed. No masking, registration or gate.
Next connect the depth and secondary length cuts before 0x2971136.
