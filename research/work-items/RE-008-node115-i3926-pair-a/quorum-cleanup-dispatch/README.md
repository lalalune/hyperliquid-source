# RE-008 #3926 · Which temporary set survives each quorum call?

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static MIT replay at 62203ff0c48a705ab0cfd58aa62748512f4315b2.
The sibling frame comparison verified the table bytes. This checks dispatch
and links both cleanup calls to the actual definition in the vote archive.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.33 and rustc 1.95.0 (59807616e), use the sibling two-build script.
Its check runs inside this replay and pins all parent inputs, both
builds, the frame index and the compiler exception table.

```sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
q=$p/quorum-frame-link
d=$p/quorum-cleanup-dispatch
(cd "$p" && sha256sum -c MANIFEST.sha256)
w=$(bash "$q/build.sh")
python3 "$d/check.py" "$w" > "$w/dispatch"
cmp "$d/trace.log" "$w/dispatch"
rustc +1.95.0 --edition=2021 --test -O "$p/tests.rs" --extern base="$w/a/libbase.rlib" --extern vote_quorum_probe="$w/a/libvote.rlib" -L dependency="$w/a" -o "$w/tests"
"$w/tests" --test-threads=1
```

## Evidence

Original ELF VAs, exclusive ends. trace.log retains the target and compiler
bytes, call relocations and seven contiguous intervals at 0x23fd5c.
The lookup uses return PC minus one. Using the return PC directly would
miss both predicate intervals. Of ten calls in 0x28aa050..0x28aa36e,
six have zero landing pad, including both collections and normal drains.
The stake call at 0x28aa141 selects 0x28aa353. The count call at
0x28aa2b1 selects 0x28aa344. Both save RAX in RBX, pass rsp+0x48
to the same map destructor, then restore the exception pointer into RDI.
The second path jumps over the first. Both reach 0x28aa363, whose PLT
stub jumps via 0x64ee178 with a JUMP_SLOT for _Unwind_Resume.

The two destructor calls themselves select 0x28aa368 and action one
(filter -1, next zero). The compiled panic_in_cleanup reference selects
0x64df4c0, a RELATIVE slot for 0x1680cab. This supports termination on
nested unwind. No runtime exception handling was exercised.

## Implementation and comparison

The independent parent Rust archive supplies the caller and rust-alloc
drop body 0x246e3a0..0x246e42b. The latter was previously an open
callee in this probe. Its sole PLT32 field at +119 names the identical
dying_next symbol used by both normal drains. The call at 0x246e416
targets 0x2447f90 and repeats while the first output word is nonzero.
Raw caller 758/798, drop 135/139. Both match completely with the eleven
reported four-byte fields placed at destination minus field VA minus four,
no masks. Four structurally decodable changes to landing pads or action
selection fail the edge oracle. Two fresh build pairs gave identical
traces. Both parent tests passed (tests.log), covering ordinary iteration
and counting only.

No registration or gate requested. Foundation already counts the drop as
node115-coll-w12-246e3a0. Local dying_next is still 673 versus 938 bytes.
Next determine whether a vote-specific Rust instantiation can reproduce
that full callee. Dynamic import resolution and private type identity remain open.
