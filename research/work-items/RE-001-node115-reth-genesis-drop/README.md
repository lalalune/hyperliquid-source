# RE-001 #3929 · Drop of the optional reth builder prefix

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation, rust-core dependency. Source base 01dcb2d409 with the
[builder packet](../RE-001-node115-reth-builder-cleanup/). All coordinates
are ELF VAs, ends exclusive. No gate requested.

## Observations

The S3 empty-attribution row at [0x5bce4d0, 0x5bce62c) agrees with the
freshly parsed .eh_frame and with the 348-byte object symbol. The conditional
call at 0x5bce652 comes from the builder's optional 0x380-byte prefix.
Both normal and cleanup paths decode through the end. In order of use,

* At 0x5bce4e5 the pointer at base +0x2c0 goes to 0x5bd2e10.
* The root at +0x2d8 is tested for null. A nonempty tree sets up two
  cursor ends. The iterator calls at 0x5bce54e and 0x5bce59f go to
  0x5bd2290. Each returned slot indexes a 24-byte buffer at node +0x2c8.
  Nonzero capacity triggers sized deallocation through 0x64df4a0.
  Unwinding the preceding map instead reaches 0x5bd33b0 on +0x2d8.
* At 0x5bce5be and 0x5bce60c the indirect call uses slot +0x20 of
  the table at +0x50, passing the address of +0x68 and words at +0x58
  and +0x60. Normal and cleanup paths transfer +0x320 to 0x5bd3290.
  The remaining fields reach _Unwind_Resume PLT 0x63f0a50 and panic
  cleanup GOT 0x64df4c0, bound in the caller packet.

## Inference and comparison

src/lib.rs models a genesis prefix containing two config maps, extra
bytes and an account map. With bytes 1.11.1, serde_json 1.0.154 with
preserve_order, indexmap 2.7.1, hashbrown 0.15.2 and tikv-jemallocator
0.6.0 the probe gives 324/348 raw equal, 308/308 outside ten four-byte
PLT32 or GOTPCREL fields (addend -4). All ten destinations are checked.
[comparison.json](comparison.json) supplies raw differences, field symbols,
hashes and the following further checks. From each relocation's own object
symbol the verifier follows and compares these four helpers.

| Destination | Bytes | Representative operation |
|---|---:|---|
| 0x5bd2e10 | 275 | Drop of a string to JSON value tree |
| 0x5bd2290 | 958 | dying_next for the string to aligned 64-byte record tree |
| 0x5bd33b0 | 201 | Drop of that second tree during unwind |
| 0x5bd3290 | 278 | Drop of an address to 152-byte account tree |

All four agree outside their own relocations. These checks add zero
registry rows. In particular 0x5bd3290 is in the rust-alloc lane.
All credited bytes come from the single unlinked symbol in genesis.bin.

## Controls and limits

In development a callback-only layout also reproduced the 348 bytes.
With the repository's bytes 1.12.2 instead of 1.11.1, the same extent
loads the data word by value rather than passing its address (first
difference +224). Replacing [u128; 4] by [u64; 8] kept the parent match
but changed the second tree's dying_next at +99. The account record with
code at +48 yielded a 262-byte tree drop. Putting the balance before code
and taking the storage drop pointer gives the recorded +80 and 278 bytes.
Replay rejects changes to the callback argument, first call displacement
and FDE end. The record names, scalar payloads, trait tables and actual
fork versions remain inferred. Neither the helper relocations nor LSDA,
CFI or final linked placement are closed. The JSON value destructor
0x5bd17a0 remains open (425 bytes here versus 324). Next isolate the
out-of-line slice drop used by that destructor at 0x5bcf220.

## Reproduce

Static reads and a library build only. Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU ar 2.42, Linux AMD64 cargo and rustc 1.95.0.
The Cargo release profile uses opt-level 3, codegen-units 16, overflow
checks and lto=false. Sources are local vendored paths pinned by the
checkout and Cargo.lock. From repository root, compare two builds to
[offline.log](offline.log) and the saved objects as follows.

```sh
p=research/work-items/RE-001-node115-reth-genesis-drop
python3 -B "$p/replay.py" --check work/genesis-a > work/genesis-a.log
python3 -B "$p/replay.py" --check work/genesis-b > work/genesis-b.log
diff -u "$p/offline.log" work/genesis-a.log
diff -u work/genesis-a.log work/genesis-b.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Generation used --record and then --register with the same build inputs,
followed by make catalogue. Registration uses the existing shard upsert.
