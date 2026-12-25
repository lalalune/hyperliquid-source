# RE-005 #3917 bridge request growth through the allocation error edge

Linux x86-64 #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`,
base 9fa1c04165a443d24a86480827008f21aa62b7b0. All addresses are ELF VAs.
This continues flat-request-insert-links (81fad809d809642de4c7723dd85e21ad2fd98e08).
That probe emitted 38 bytes for grow_one. The catalogue already has a
separate dependency match for 0x43bc210. The new question is whether
the request insertion itself can select a matching instance in one build.

## Reproduce

From the repository root on Linux x86-64 with work/ present, run

~~~sh
d=research/work-items/RE-005-node115-bridge-request-mutation/flat-request-growth
python3 "$d/replay.py" >work/flat-growth.log
diff -u "$d/offline.log" work/flat-growth.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
~~~

The sibling probe supplies the row and INSERT. No Cargo dependencies.
Python 3.12.3, pyelftools 0.33, GNU binutils 2.42, rustc 1.95.0.
The replay twice invokes
`rustc --edition=2024 -O --crate-type=rlib -Ccodegen-units=16 -Cllvm-args=-inline-threshold=100 growth.rs`
in temporary directories and extracts with ar. The threshold and extra
address vector are compilation experiments. Neither is claimed as original
build provenance. Only the independent Rust test executable runs.

## Evidence

- Change types: non-ui
- Test results: both builds produced identical objects. The separate rustc --edition=2024 -O --test build passed full_rings for 729 cases including empty growth and every insertion position and rotation at full capacities 1 through 12.
- Runtime logs: offline.log contains static target bytes, object bytes, references, FDE checks, wrong-layout and wrong-destination failures, and the offline Rust test.
- Proof of change: the actual relocation at insert_mut+43 selects grow, whose relocation at +13 selects the 104-byte stride grow_one. The target GOT slots 0x64eaea8 and 0x64e6730 lead to 0x455f840 and 0x43bc210 respectively. Selecting the other 100-byte function with stride 20 fails the same comparison.

## Implementation and comparison

The sibling replay establishes the insertion and deque growth FDEs.
This build matches those again and extends the chain through the full
100-byte FDE at 0x43bc210. Unlinked raw equality in order is 286/320,
132/144 and 94/100. All three match after applying only the logged
PC32, PLT32 and GOTPCREL references with addend -4. Zero raw identical,
three relocation-only, zero unmatched within this chain. No masking.
The code doubles capacity with a minimum of four for valid full rings,
passes alignment 8 and stride 104 at 0x43bc236, and calls 0x43bd550.
Tag 1 branches to 0x43bc264 to forward the two error words through
0x64df498 to 0x141e264. The other path stores the new pointer then
capacity. Moving either reference by one byte failed equality.

## Results and limitations

No additional window registration or gate. Retain the call edges for
review. The allocation helper at 0x43bd550 is a separate unmatched
extent, 175 source bytes versus 233 target. Its target multiply and
overflow checks precede allocation. The error routine, actual allocator,
unwind and drop behavior are outside this comparison. No claim of target
execution or equivalence of the row types. Next investigate the shared
allocation helper's alignment-dependent paths.
