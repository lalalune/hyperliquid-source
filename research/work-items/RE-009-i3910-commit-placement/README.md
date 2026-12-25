# RE-009 #3910 · Placing the four checkpoint mutations in the EVM commit

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The reference tree is `3ec973d625a1aced38545d4d46000651ed099323`, plus
[the earlier consumer probe](../RE-009-i3910-checkpoint-consumer/).
One existing EVM window, `0x38c3240..0x38c3a91`, 2,129 bytes. No additional
Storage bytes, ownership change or gate claim.

Can the [matched ThinLTO source](../RE-009-i3910-storage-dec24-evm-state-commit/harness/)
predict its operands without reading this caller? Yes for the checkpoint calls.
For one cleanup helper, predicting the exact local copy requires an assumption
about which sections survived linking.

| Compiler section | Equal raw bytes | Compared outside fields | Remaining fields |
| --- | ---: | ---: | --- |
| [Original](../RE-009-i3910-storage-dec24-evm-state-commit/bodies.bin) | 2,000 | 1,989 / 1,989 | 35 |
| [Bounded placement](bounded.bin) | 2,123 | 2,121 / 2,121 | +0x7b7 and +0x835 |
| [Including the local-copy prediction](placed.bin) | 2,129 | 2,129 / 2,129 | none |

Use `bounded.bin` with the `bounded_relocations` array in [records.json](records.json)
for the conservative comparison. Two of the eight bytes inside those fields already agree.
The full prediction is separate and falsifiable. Neither file is a linked node.

## Method

[place.py](place.py) builds the existing harness twice in separate temporary directories.
The commit, core and std object sets must be identical. The source is the complete
2,129-byte STT_FUNC, with 35 zero-filled four-byte fields. The code reads symbols,
addends, local references, constant sections, function bodies and unwind information from
the new ET_REL objects. It uses no recorded destinations from the commit packet.

After validating the ELF digest, [witness.py](witness.py) replaces the entire subject
FDE in its working image with traps and rejects attempts to read it. This excludes both
outgoing edges and potential search hits from the caller. It indexes other FDEs by
length and compares complete bodies outside the respective compiler relocation fields.
It checks the fields against instruction boundaries. Only after both predictions
are complete does it restore the subject, verify the ELF digest again and compare the
results, decode each operand and consult the earlier consumer packet. The SHA-256
printed before restoring the subject matches the captured body for the full prediction.

For PC32 and PLT32 the encoder writes S + A − P in little-endian form. GOTPCREL uses the
slot as S. P is the field VA. The state word uses the cache base with A = 20, yielding
base +24 after the four-byte displacement. The other addends are −4. No instruction
rewrites, register changes, padding or target-byte copies.

## Checkpoint calls

| Caller instruction | Field | Predicted entry | Argument and additional witness |
| --- | --- | --- | --- |
| 0x38c34f9 | +0x2ba | 0x3c27ba0 | DB and 20-byte account address. Also called by the account writer. |
| 0x38c352a | +0x2eb | 0x3c27d10 | Storage at DB +0x1210, address copy and length 20. Also called by the writer. |
| 0x38c364d | +0x40e | 0x3c27a20 | Storage and a 56-byte key, index at +0 and address at +32. Three erase sites in 0x434d2c0. |
| 0x38c3809 | +0x5ca | 0x3c287d0 | Same key plus the 32-byte present value. Three update sites in 0x434d2c0. |

Each [erase](../RE-009-i3923-abci-lthash-erase/) and
[update](../RE-009-i3923-abci-lthash-update/) compiler body matches one indexed FDE.
The verifier also checks every one of their external references. Slot erase and
update share the read at 0x3d48700. Both and the prefix deletion share the slot entry
routine at 0x3c29370. All four reach the same row expansion at 0x36c6100.
The [account writer](../RE-011-node115-evm-account-put/) independently matches
0x38c2a40 and has a unique RELATIVE GOT slot, 0x64e9530. It provides independent
references to both deletion methods, the bytecode Arc release and the allocator.
The two mergeable 16-byte constants are selected through its constant-pool references.
The writer also uses the same bytes in a contiguous 32-byte literal at another address.

Each of the [three table constructors](../RE-009-i3923-abci-dec24-lthash-tables/)
has three cold paths with the same five operands. These give the LazyLock base
0x64f01c0, its state at +24, the vtable 0x63fe250, the Location 0x63fe278 and the
Once slot 0x64df9f0. The [separate DB consumer](../RE-009-i3910-storage-relro/)
and its RELATIVE slots check both read-only records. The fresh objects supply the
static bytes, both callback shapes, file path and line 219 column 20. The cache's
initializer still has an [extent mismatch](../RE-015-node115-base-build-mode-arguments/).
The harness models its layout with a String. Its actual type is open.

## Drop copies and limits

The fresh objects uniquely locate the outer item, outer iterator, Once and cleanup panic.
The [bytecode Arc probe](../RE-002-node115-tokio-revm-bytecode-arc/) uniquely locates
the slow release. The dynamic symbol and relocation tables give the memory imports and
the unwind PLT entry. Three other functions have indistinguishable copies.

* Three slot table drops match. A disjoint path from the calling handler at 0x433e7a0
  through 0x4323870 and 0x4355810 selects 0x3ec3f80.
* Two slot iterator drops match. Only 0x3ec4260 immediately follows the outer iterator
  at 0x3ec4180 in both aligned code and the FDE stream. Both iterator symbols come
  from the same freshly compiled object. Only the other copy has external direct callers.
* Nine boxed AccountInfo drops match. The compiler emits a local section reference.
  Only 0x38ebf50 has no other E8/E9 entry reference with the commit hidden. No candidate
  is a RELATIVE addend. Assuming local glue survived because a direct caller needs it,
  0x38ebf50 predicts both fields. This is the only additional assumption in `placed.bin`.
  The scan cannot exclude computed references, unrelated retention or different linking
  rules. The comparison in `bounded.bin` keeps both operands blank.

The [earlier Rust probe](../RE-009-i3910-checkpoint-consumer/src.rs) uses real revm
types and still emits 2,141 bytes with 342 common positions. Its 33 roles agree in
order after accounting for the two merged sites. The ThinLTO harness uses modeled
types, helper signatures and a build-only width check. Its CIE, personality, range,
CFA program, exception table and type entries agree. The original 117 return and 11
modeled exception cases visit every non-NOP instruction in each body. These checks
exercise the arguments at the helper boundaries. The helpers' internal effects and
whether each exception can happen remain outside this comparison.

## Reproduce

Run from the repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and Rust 1.95.0. No registry packages are needed for the build.
Neither the capture nor the linked harness runs.

```sh
p=research/work-items/RE-009-i3910-commit-placement
python3 -B "$p/place.py" > work/commit-placement.log
diff -u "$p/offline.log" work/commit-placement.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The initial run used `--record`. A second run reproduced [offline.log](offline.log).
Both runs reject 35 displacement flips, 11 alternate cleanup copies, five role swaps
and eight semantic mutations. The records retain raw differences, candidate sets,
individual field encodings, object digests and the frame.
