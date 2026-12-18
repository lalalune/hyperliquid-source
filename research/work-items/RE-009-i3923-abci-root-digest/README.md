# RE-009 #3923 · ABCI root digest at 0x41c5140

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `62701879d0`. Static analysis only. The question is whether
the [tree encoding](../RE-008-abci-hash-tree-encoding-115/) and
[unkeyed BLAKE3](../RE-009-node115-abci-blake3-root/) explain the entire
body including the serialization failure and cleanup paths.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12, Capstone 5.0.7,
pyelftools 0.33 and rustc 1.95.0, use a new scratch directory.

```sh
p=research/work-items/RE-009-i3923-abci-root-digest
q=research/work-items/RE-010-node115-l1-shared-hash-byte-matches/harness
cargo +1.95.0 fetch --locked --manifest-path "$q/Cargo.toml"
python3 -B "$p/digest.py" --out work/root-digest >work/root-digest.log
diff -u "$p/offline.log" work/root-digest.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x41c5140 --stop-address=0x41c540a artifacts/node/115/hl-node
python3 -B tools/abci_hash_tree_encoding_115.py --check
python3 -B -m unittest tests.test_abci_hash_tree_encoding_115
```

Initial recording adds `--register` to the digest.py command. The verifier
copies only the unchanged Cargo.toml and lockfile from the MIT
l1_shared_hash harness into a fresh app with one src/main.rs. Copying
the harness's other src/bin targets as well made Cargo reject the
extra rustc flags on a clean build. It compiles [digest.rs](digest.rs)
twice and [control.rs](control.rs) once using the command in [offline.log](offline.log).
The release profile uses ThinLTO and checked overflow with blake3 1.7.0,
serde 1.0.228, rmp 0.8.15 and rmp-serde 1.3.0. Unresolved hex is
an external ABI boundary. No linked probe or captured executable is run.

## Observations

* In ELF VAs, 0x548db1a calls via the relative slot at 0x64e7820 into the
  .text FDE 0x41c5140..0x41c540a, exclusive end. The root tag comparison
  at 0x41c5192 selects children for byte 1, taking the vector at +8 to
  0x41444a0. The other arm passes 32 bytes at +1, a 66-byte scratch
  buffer and a false flag to the hex formatter via 0x64e4d08. The result
  goes to 0x41c6110.
* At 0x41c5233 a serialization error saves the payload and releases the
  temporary vector if allocated. 0x41c526c..0x41c5276 clears all 32
  output bytes before error disposal. The I/O payload goes through
  [0x41c6ff0](../RE-009-i3923-abci-root-leaf-drop/). Other error kinds
  branch to the epilogue or share the allocation release at 0x41c53b1.
* At 0x41c52c9 success loads the vector. Platform detection, update and
  finalize use slots 0x64df488, 0x64df510 and 0x64df518. Two RIP-relative
  loads at 0x41c52f5 and 0x41c5301 address 0x457ae0 and 0x457af0. The
  object references one 32-byte IV at offsets 0 and 16. Both referenced
  byte ranges are checked against the ELF. Finalization copies 32 bytes to
  the caller. Landing pads at 0x41c53d8 and 0x41c53e8 clean up the owned
  vector and resume unwinding through 0x63f0a50.

## Comparison and limits

The single complete STT_FUNC in [body.bin](body.bin) matches 666/714 raw
bytes and 662/662 outside the 13 rustc four-byte relocations. The indexed
census gives one match. [records.json](records.json) records the field
offsets, kinds, addends, decoded targets, slots, IV, and exception data.
The CIE comparison omits the personality displacement and checks its
slot separately. FDE comparison excludes the CIE distance, initial PC,
LSDA displacement and trailing DW_CFA_nop padding. The 28-byte LSDA
matches directly. Every one-bit displacement mutation survives the mask
and fails the destination check. Mutating the entry, either branch byte or the zeroing instruction fails,
as do truncation and extension.

The Rust model uses a two-variant repr(u8) enum. Only valid discriminants
are assumed. Direct tag and aligned payload access reproduce the observed
branch. Retaining the io::Error drop function in the app and through the
generic helper keeps it out of line. The conventional match control with
only the generic helper gives the same extent but tests tag zero and jumps
on equality. Bytes +0x54 and +0x55 differ outside relocations. Neither
difference is masked. The zero fallback and field roles are inferred from
the combination of the compiled comparison and the observed control flow.

The same build qualifies BLAKE3 detection, update and finalize outside
relocations (116/116, 2142/2142, 184/184). The sequence writer is
1023/638 bytes and the string writer 1101/1270 (source/target).
A local relocation points to the 173-byte I/O error drop, short of
the target's 209 bytes. The verifier looks up the section in the
root's own object. A second local definition with the same name in
a different code generation unit matches 189/189 outside relocations.
It is **not** the called implementation. The records preserve it as
a negative placement control. None of these helpers gets new credit.

The helper destinations are bound here. Their transitive implementations,
allocator, final link layout and complete data and exception sections remain
open. No vtable dispatch occurs in this body. This isolated reconstruction
does not prove the compiler dependency graph, linked node identity or
runtime behavior. No gate change. Next compare the root serializer's
complete caller and its tree ownership transfers.
