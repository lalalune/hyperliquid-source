# RE-008 #3926 · Snapshot of stakes and active signers

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Addresses are ELF VAs, intervals end-exclusive. Static comparison, nothing was run.

## Result

| FDE | Bytes | Raw equal | Outside fields | Function |
| --- | ---: | ---: | ---: | --- |
| [0x57e71b0, 0x57e73c6) | 534 | 506 | 502/502 | `snapshot`, state offsets of the consensus caller |
| [0x24b7700, 0x24b7916) | 534 | 502 | 502/502 | `snapshot`, second state layout |
| [0x5b8df90, 0x5b8e440) | 1,200 | 1,148 | 1,140/1,140 | `Vec<Address>` from a consumed set, filtered by an exclusion set |
| [0x5b8b830, 0x5b8bb41) | 785 | 736 | 729/729 | `Vec<Address>` from a consumed set, all but one address |

Four complete functions, 3,053 bytes, with equal unwind records (CFA program, personality, LSDA sites).
The two Vec constructors are alloc code with a first-party closure inlined and carry the `rust-alloc` dependency.

## Observations

* Both snapshots take a pointer to a pointer to the state. They copy the tree at +0x1be8 (+0x1078), read an
  L1Map ring or tree of 112-byte rows at +0x19c8 (+0xe58), pass its iterator to the known signer set constructor
  0x451d9a0, then pass the consumed set and the address of the tree at +0x1a78 (+0xf08) to a second constructor.
* The result has the tree copy at +0, the filtered set at +0x18, the word at state +0x10 and the byte at state
  +0x4998 (+0x3e28).
* The two trees at map +0xb0 and the row size are those of the staking state in
  [RE-008-staking-restore-3c374e0](../RE-008-staking-restore-3c374e0/) (`profiles` +0xd0, `jailed` +0x180), whose
  L1Map source and [signer projection](../RE-008-staking-profile-signers-3dc9ec0/) are used here.
* 0x57e71b0 has one caller, 0x4dff29d in the function with the locations node/src/consensus/execution_state.rs
  128 to 155. 0x24b7700 is called at 0x2af12f5, 0x2af6ff9 and 0x2cbc9ca.
* 0x5b8df90 is called at 0x534899a, inside the set constructor 0x5348950 that 0x57e71b0 calls. 0x5b8b830 is called
  at 0x5a79c2f, in the function with locations in node/src/consensus/rpc.rs. Its closure holds one pointer and
  compares the 20 bytes at pointer +0x20.

## Inference and assumptions

* `snapshot`, `stakes`, `round`, `flag`, `Local` and the paddings are names and placeholders of the model.
  That the excluded set holds the jailed signers follows from the staking packets, not from this code.
* The active set must be built by a method and a helper that are not inlined in the source unit. With the same
  statements written in place the compiler keeps 540 bytes and other registers for the ring branch.
* Two reserve users in [lib.rs](lib.rs) keep the growth helper out of line. This is a build device.

## Comparison and controls

[check.py](check.py) reads the final ThinLTO objects. Every four-byte relocation field is masked, its destination
is read from the node and checked against the build: imports by name, the unwrap location by path, line and column
(alloc btree/map.rs:306:46 in both snapshots), local functions by comparing the callee of the same build.
[offline.log](offline.log) lists all 45 fields. Callees that differ in this build (tree clone, tree drop, `dying_next`
and the sets that 0x5348950 and 0x22bd560 build) are compared by the packets that own them and get no credit here.

Each function fits no other FDE of its size in the node. Every changed byte outside a field is rejected, and so is
each snapshot against the other address (26 differing bytes, the state offsets).

## Reproduce from repository root

```bash
p=research/work-items/RE-008-i3926-active-signer-snapshot
make fde-index
for d in work/ass-a work/ass-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" | cmp - "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Rust 1.95.0, Python 3.12, pyelftools 0.33.

## Remaining gaps

The full state layout, field meanings, the 415-byte set constructor 0x5348950 (425 bytes here, another sort
helper split) and the callers. No gate change.
