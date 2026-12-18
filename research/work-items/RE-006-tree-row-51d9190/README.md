# RE-006 #3915 — Removing a wide row from the tree representation

This static comparison covers two orderbook call edges into Rust alloc on Linux
x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The source baseline is the RE-006-trigger-remove-2dca280 packet on
2734fd32ac9004c5cffe43229430540a2e0a7284, locally 4afaa0180f.
The input hashes in windows.json identify the probe files across rebases.
The question is whether the previously unequal standalone tree helper can
be rebuilt with the same layout and its two failure branches accounted for.

## Reproduce

Run from the repository root with Python 3.12, Capstone 5.0.7, pyelftools 0.33
and rustc 1.95.0 (59807616e), on Linux x86-64. These commands compile a
sysroot-only rlib and staticlib in temporary directories and parse ELF files.
No captured program or generated probe runs. There are no Cargo dependencies.

```sh
p=research/work-items/RE-006-tree-row-51d9190
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --rebuild >work/tree-row-rebuild.log
cmp "$p/offline.log" work/tree-row-rebuild.log
python3 -B "$p/verify.py" >work/tree-row-replay.log
tail -n+2 "$p/offline.log" | cmp - work/tree-row-replay.log
```

The original capture used `python3 -B "$p/verify.py" --write >"$p/offline.log"`.
Registration uses `python3 -B "$p/verify.py" --register` followed by
`make catalogue`. The verifier calls the shared orderbook registrar.
The exact rustc command vectors are in build(). Both use edition 2024, -O,
overflow checks and four codegen units. The rlib uses PIE and LLVM inline
threshold 225. ThinLTO uses threshold 400 and saves its objects. Reusing
the earlier row type, this probe also retains an extract_if user of the
same BTreeMap. This affects inlining and does not imply such an entry point
was present in the original project. The compiled section is alloc's
BTreeMap::remove. The distinct 50-threshold control yields 378 bytes.

## Evidence

Addresses are ELF virtual addresses, ends exclusive. The two reachable call
sites belong to the wide book removal paths in RE-006-trigger-remove-2dca280.
That packet traces the enclosing calls to the level.rs Location.

| Caller and offset | Complete extent | FDE | LSDA |
| --- | --- | --- | --- |
| 0x4dde1c0 + 0x2a | [0x51d9190, 0x51d9355) | 0x132e554 | 0x395abc |
| 0x4ddcae0 + 0x2a | [0x51d7d80, 0x51d7f45) | 0x132e3d0 | 0x395a18 |

The null-root branch at +0x1d and exhausted-height branch at +0x87 return
tag 3. The unsigned comparison at +0x5a and equality branch precede the
call at +0xc5 to 0x4d2fb90. After the 224-byte copy, +0xdd decrements
the count at descriptor +16. If the flag is set, the code checks the root
and height before installing the first child at old root +0x9b0, clearing
its parent pointer and freeing the old 0xa10-byte node. The payload copies
use 208 bytes alongside the qword tag. The two failure paths reference
alloc btree/map/entry.rs line 614 column 42 and btree/node.rs line 618
column 9. The LSDA covers [0x178,0x1a0) relative to entry and routes
cleanup to +0x1a2. Tag 2 selects the second row address at +0x1b4.
The only unreachable instruction with that pad included is the NOP at +0x79.

## Implementation and comparison

Two builds agree on the extracted objects. windows.json retains the unlinked
section bytes, symbol names, RELA fields, panic data, frame records and
helper sections. offline.log records all original differences and bindings.
bodies.bin contains only the two placed results. For each extent the verifier
fills three PLT32, six GOTPCREL and three PC32 fields with S + A - P using
the target layout. It checks the memcpy import, relative GOT pointers,
the two full Location records including relocated path strings, and the
33-byte assertion. The two exception tables and CFI match with the CIE
personality reference resolved to 0x5cad7b0. No text masks, trimming,
padding or transplanted instructions are used.

Both placed bodies match, 906/906 bytes in two disjoint rust-alloc windows,
zero first-party bytes. Reusing either placed body at the other address
fails. Each individual displacement mutation, branch/tag/size mutations,
shortened extent, changed path, assertion, Location, LSDA and CFI are
rejected. The same build independently matches 0x4d2fb90 (730 bytes,
remove_kv_tracking) and 0x51c7af0 (62 bytes, row cleanup) after placement.
Both already have foundation entries and receive no new registration.

## Results and limitations

The names and inferred row layout describe a compatible specialization.
The build does not establish the original types or compiler options.
Placement depends on #115 bindings. Runtime memcpy resolution, the complete
link graph, helper unwind records, whole-component ownership, vtables,
and end-to-end behavior remain open. No gate change. Next compare the
remaining level-map destructor at 0x5252e30 against its lower-address copy
and investigate the loop-exit code layout.
