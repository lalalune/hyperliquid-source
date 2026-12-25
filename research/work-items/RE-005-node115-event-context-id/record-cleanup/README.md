# RE-010 #3914 · Ledger cleanup from the recorder to nested event tags

Linux x86-64 l1-shared. Node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 03e53f98a374e0cac10f89b965c8739e7a4b9081.

## Reproduce

From root with Rust/Cargo 1.95.0, Python 3.12, pyelftools 0.33 and
Capstone 5.0.7. Compile only. Fresh work directories, locked offline
ThinLTO with saved objects. No captured or compiled ELF execution.

```sh
set -e
p=research/work-items/RE-005-node115-event-context-id
r=$p/record-cleanup
export PYTHONPATH=$p/record-token-failure
for i in 3 4 5 6; do
  mode=outer
  script=$p/record-writers/build.sh
  if [ "$i" -gt 4 ]; then mode=inner; script=$r/build.sh; fi
  bash "$script" "writers$i"
  bin=work/i3914/writers$i/release/block_events_bin
  if [ "$mode" = outer ]; then python3 -B "$p/record-writers/check.py" "$bin"; fi
  python3 -B "$r/check.py" "$bin" "$mode" > "work/$mode$i.log"
done
cmp work/outer3.log work/outer4.log
cmp work/inner5.log work/inner6.log
sha256sum work/{outer3,inner5}.log
```

## Evidence and implementation

The drain census marked 51c15a0 as an unnamed section. In the
[outer build](outer3.log) the tail jump at 51ca6c1 and calls at
51ca75f, 51ca77c, 51ca791, 51ca79e and 51ca7b1 all reach the same
MiscEvent drop symbol. Signed table offsets at 91d8c0 resolve to
the same seven function-relative landing offsets in both ELFs.
Selectors 0, 1 and 2 from ledger_record.rs all return at +65 without
freeing record fields. Selector 3 uses +216 and reaches 51c1890
via the jump at 51c16a1. The generic Delta stand-in there is 498
bytes against 363.

The [inner build](inner5.log) substitutes only the LedgerUpdate
payload with the MIT vote-event-handlers layout in a scratch copy.
It derives Debug and adds a vector user to retain drop glue. The
296-byte drop used by Vec<MiscEvent> now links directly to the
363-byte body. Its 24 relative entries at 91d8dc all agree, including
the nonnegative selector 21 at +264. Selector values beyond 23
take the default branch. Names and non-owned fields remain inferred.

## Results and limitations

Both pairs produced identical logs within each pair. ELF VAs, raw bytes,
FDE fields, and four-byte PC32, PLT32 and GOTPCREL masks in logs.

| Build and VA | Raw equal | Equal outside fields |
|---|---:|---:|
| Outer 51ca4e0 | 670/740 | 656/656 |
| Outer 51c15a0 | 273/296 | 272/272 |
| Inner 51c15a0 | 275/296 | 272/272 |
| Inner 51c1890 | 327/363 | 327/327 |

All eleven inner deallocation fields resolve to sdallocx via RELATIVE.
All 124 table bytes tested for single-bit corruption in each ELF.
Truncation and redirected outer edges rejected. Replayed both writer
checks after the drain harness switched to by-value time on main.
All unmasked counts held. Linked raw writer counts were 441 and 439.

The inner send is 781 bytes and its six edges reach a 598-byte
expanded copy. Its vector references the matching copy separately.
The checker verifies that distinction. No single-build chain, B-tree
body equality, allocator body comparison, ownership of unknown fields,
or whole ELF identity claimed. No new registrations or gates. Next
test sharing nested destruction across the two codegen units while
preserving the 740-byte send and both 477-byte writers.
