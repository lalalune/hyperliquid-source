RE-009 node 115: block point reader 0x2698f40, source shape and byte match
==========================================================================

Status: one window matched and registered. 0x2698f40..0x26990ca (394 B, complete FDE in
first-party:storage) is reproduced by the archive-admission build with point-match.patch applied.
The rebuilt body equals the target in every byte outside its 11 relocation fields (353 B raw-equal,
44 B masked), and placing the 11 relocations at independently resolved destinations gives the target
bytes exactly (match.py, offline.log). It is registered as node115-fp-storage-block-point-2698f40 in
research/byte-windows/fp-storage.json; it was not registered before this revision.
The patch is not applied to src/ (see Unknowns). Earlier sections below record the partial steps.

Target: hl-node 115, SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Model under test: src/node115-db/archive-block/reader.rs BlockReader::point, built through
research/work-items/RE-009-node115-archive-admission (rustc 1.95.0, ThinLTO).

Observations (static, verify.py, offline.log)
---------------------------------------------
- The frame is 0x7a8 bytes with six callee-saved pushes. The database is the Arc payload at self+0x18 (+0x10).
- The key builder 0x26990d0 is called with rsi = self and rdx = height unchanged, and it passes self
  unchanged to key_prefix 0x2697f20. Neither function had its arguments promoted.
- get_pinned 0x2a0d810 result: the Option tag is tested as dword == 1. decode 0x26985d0 is a direct call.
- After decode, the Err test (word 0 == 2) comes before the pin is destroyed. GOT 0x64e61b8 is
  called separately in the Err arm and in the Ok arm. The result is written to the out pointer after the destroy.
- The decode error word at +8 has three drop arms. Tags 0 and 1 drop nothing. Tag 2 drops a
  pointer through the first slot of the vtable it points to (mov rax,[r14] then call [rax]), the
  way anyhow::Error is dropped. Every other tag frees a capacity/pointer byte buffer at +0x10.
  A dead cmp r13,3 is left in.
- Ok(None) from get_pinned sets ebp=2 and joins the common result write.
  A get_pinned Err writes None and then frees the error string.
- The result is moved as a 0x28-byte header (5 registers) plus a 0x3b8-byte tail, twice.
- A scan of 0x2600000..0x2c00000 finds these direct callers: key 0x26990d0 from 0x2698086,
  0x269809c and 0x2698f67; key_prefix from 0x26980a9 and 0x26990e4; decode from 0x2698337 and
  0x2698fc4; point from 0x2b2c078. Most of these lie in scan 0x2698000.
  Other callers outside that range are not excluded.

Comparison (probe.sh, full output in offline.log)
-------------------------------------------------
probe.sh builds the admission probe (baseline, patched and the two variants below) with empty librocksdb/libsnappy archives and
unresolved symbols ignored (objects only, nothing is run). compare.py normalizes call targets and RIP offsets.

| build | model size | normalized insns | insns in matching runs | diff lines |
| --- | ---: | ---: | ---: | ---: |
| current model | 257 B | 65 | 30 | 98 |
| point-shape.patch | 361 B | 93 | 42 | 102 |
| target | 394 B | 93 | | |

point-shape.patch makes these changes (see the patch for the exact code):
1. point declares the decode result and the get_pinned result as locals before the match, and
   decodes inside the Ok(Some(pin)) arm. The pin is then dropped before the decode error and
   the get_pinned error, as in the target (edition-2021 tail-temporary order emulated in an
   edition-2024 crate). This gives the dword == 1 Option test, the per-arm destroy and the Ok(None) join.
2. StoredDecodeError gets the target's drop shape: unit tags 0 and 1, anyhow::Error at 2, and String at 3 and 4.
   The names and the meaning of tags 0 to 3 are not known.
3. decode_stored is moved into the reader module and made crate-private. The call becomes direct
   (same CGU), as in the target.

Some numbers got worse with the patch: the normalized line diff grows from 98 to 102. The table reports both measures.

Key owner follow-up (keys-type.patch, keys-impl-module.patch, callers.py)
--------------------------------------------------------------------------
Question: why does the target call key 0x26990d0 directly with rsi = self and rdx = height,
without the argument promotion the model gets?

Observations (offline.log):
- callers.py scans all of .text for rel32 call/jmp transfers to key_prefix, key, point and decode,
  and all of .rela.dyn for address references. It finds 8 transfers, all listed above, and
  0 address references. No caller exists outside the reader cluster and no vtable holds them.
- probe.sh now builds two more variants on top of point-shape.patch:

| build | model size | normalized insns | insns in matching runs | diff lines | argument setup before the key call |
| --- | ---: | ---: | ---: | ---: | --- |
| patched | 361 B | 93 | 42 | 102 | loads [rsi+0x8], [rsi+0x10] (promoted to ptr, len), rcx = height |
| keys-type.patch | 347 B | 89 | 43 | 96 | none: rsi = self, rdx = height pass through, as in the target |
| keys-impl-module.patch | 361 B | 93 | 42 | 102 | same as patched |

  keys-type.patch moves key_prefix and key onto a separate type (keys::Prefix, a Vec<u8>
  newtype held at the old field) defined in a child module. keys-impl-module.patch keeps them as
  BlockReader methods and only moves the impl block into that module. All three first calls are
  R_X86_64_PLT32 (direct). In the keys-type build the post-ThinLTO objects define point in
  cgu.05 and Prefix::key/key_prefix in cgu.11.

Inference: rustc places an inherent method in the codegen unit of its self type's module, not
the impl block's module, so only a different owning type separates the helpers from point. Once
they are in another CGU of the same crate they get external hidden linkage: the call stays direct
and LLVM can no longer promote the self argument. This matches the existing model in
src/node115-db/src/block_reader/table.rs, where key and key_prefix are BlockTable methods, and
the registered windows 0x2697f20 and 0x26990d0 (RE-009-i3910-storage-relocations-wave2, already
registered, not credited here). The 347 B variant still differs from the 394 B target in the
decode result move (0x20 + 0x3c0 against 0x28 + 0x3b8) and in the frame size (0x7b8 against 0x7a8).
No window is claimed.

Match (point-match.patch, match.py)
-----------------------------------
point-match.patch is a diff against src/ that contains point-shape.patch, keys-type.patch and three
more changes. Each change was found from one remaining difference in the disassembly:

1. point calls an inlined helper get(&self, height) -> Result<Option<CheckedArchiveRow>, StoredDecodeError>
   and turns it into an Option with match { Ok(row) => row, Err(_) => None }. get binds the pin with
   let Some(pin) = get_pinned(..).map_err(..)? else { return Ok(None) } and returns
   decode_stored(&pin).map(Some). This gives the decode result test before the pin destroy and one destroy per arm.
   It also gives the Ok(None) join with ebp = 2 and the 0x28 + 0x3b8 result move: Result<Option<Row>, E> moves the
   whole 0x20-byte error, so SROA splits the header at +0x28. The get_pinned result slot is colored with the value
   length slot and the Ok tail temp, which gives frame 0x7a8. found.ok().flatten() instead drops the error
   before storing None.
2. The get_pinned error becomes StoredDecodeError::Text(e.into_string()) (tag 3). Its String drop then
   shares the decode error drop block, which explains the dead cmp r13,3 and the jump into the shared
   test r14,r14 free path.
3. BlockReader::block is inline, so the caller's CGU references point and point is not internalized.
   It keeps the C calling convention and returns the sret pointer in rax (mov rax,rbx).

| build | model size | normalized insns | insns in matching runs | diff lines |
| --- | ---: | ---: | ---: | ---: |
| point-match.patch | 394 B | 93 | 93 | 0 |

match.py --generate reads the post-ThinLTO object and writes point-rebuilt.bin (unrelocated rebuilt bytes)
and match.json. match.py --verify needs no build. It resolves each relocation destination without reading
displacement bytes in the target window:
direct calls to key, get_pinned and decode by registered window id (0x26990d0, 0x2a0d810, 0x26985d0),
GOT slots for rocksdb_pinnableslice_value/destroy and _rjem_sdallocx by .rela.dyn RELATIVE addends equal to
registered window starts, memcpy by its .rela.dyn GLOB_DAT symbol, and _Unwind_Resume by .rela.plt plus its
.plt stub. It then places the fields and compares the result with the target. probe.sh rebuilds the patch from a fresh
target dir and checks the object against point-rebuilt.bin (match.py --object).
The callee windows were already registered. Only 0x2698f40 is new (394 B).

Inferences
----------
- Superseded: the earlier guess of edition-2021 temporary order is not needed. The matching shape
  compiles in the edition-2024 crate (point-match.patch).
- key and key_prefix are probably referenced from outside their own codegen unit in the target.
  Declared pub in the model, they stop being argument-promoted but are called through the GOT.
  Declared pub(crate) or private, they are promoted to (ptr, len). The target shows neither.

Unknowns / next steps
---------------------
- Answered above (separate owning type in another CGU). keys-type.patch is not applied to src/.
- Frame layout: answered by point-match.patch (above).
- The real variants of the decode error enum. Tags 0 and 1 (unit) and 2 (anyhow-like) are inferred from
  drop code only; tag 3 holding the database error text is inferred from the shared drop block. The names are not known. The stored-archive-errors packet observed only tag 4 being constructed.
- point-match.patch is not applied to src/. It removes PartialEq/Eq from StoredDecodeError (anyhow::Error
  has neither) and moves decode_stored. Folding it in needs the archive-block tests and the packets below rechecked.
- The patch is not applied to src/. RE-009-node115-archive-admission, -pinned-block-value and
  -stored-archive-errors bind the current symbols and layouts.
- The admission Cargo.lock on main is stale (a --locked build wants 4 new path packages).
  probe.sh builds without --locked and restores the lock on exit.
