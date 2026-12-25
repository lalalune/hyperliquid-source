# RE-002 #3929 · peeking_take_while and RocksDB variadic field order

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Assignment revision `04440a314c2fd3c12b49c4731ebc07161f27158d`.
The shared checkout advanced to `09bf261800fdc7f994a4165cc7a2968f48cd5aab`
by replay. Git diff showed no changes between these revisions under
src/node115-db, the native comparison shard or the RocksDB source-link packet.

## Which layout reaches the logging calls?

The independent archive-block and rocksdb-checkpoint locks lead through
librocksdb-sys 0.11.0+8.1.1 to build dependency bindgen 0.65.1 and
peeking_take_while 0.1.2 (MIT/Apache-2.0). In bindgen's ir/comp.rs,
raw_fields_to_fields_and_bitfield_units collects ordinary members until
a width appears, then collects the consecutive bitfields. The adaptor's
src/lib.rs leaves a rejected item in Peekable for the next pass.
The native fields.rs probe uses the actual crate on the generated
__va_list_tag member names. It checks the all-ordinary case and inserts
two test bitfields at each of five boundaries. Both transitions preserve
the next member. These insertions are probe inputs only.

For default GNU Linux x86-64 headers, librocksdb-sys/build.rs copies
bindings-x86_64-unknown-linux-gnu.rs. Its layout assertions give a 24-byte,
8-aligned record with two u32 offsets followed by two pointers. I checked
that order against two distinct va_start sequences in #115 and traced
where each initial cursor points. Addresses are unrebased ELF VAs.

| Field | Log at 0x5fceda0 | Header at 0x5fceea0 |
|---|---|---|
| +0 gp_offset | 24, first saved rcx | 16, first saved rdx |
| +4 fp_offset | 48, xmm0 when al is nonzero | 48, same conditional save |
| +8 overflow_arg_area | S+0xf0 | S+0xe0 |
| +16 reg_save_area | S+0x20 | S+0x20 |

S is rsp after the prologue. With SysV AMD64, three pushes plus 0xd0
reserved bytes in Log, or zero pushes plus 0xd8 in Header, put both
overflow pointers exactly one return address above entry rsp.

* At 0x6033118 DeleteScheduler::DeleteFile calls Log with edi=1 and al=1.
  The two RIP references select the file name and line-73 format matching
  file/delete_scheduler.cc and logging/logging.h. In format order, the
  file, path and rate occupy rcx/r8/r9 saved at S+0x38/40/48 (hex).
  The pushed [rbx+0x10] trash size is the first stack argument, at
  S+0xf0. The ratio from [rbx+0x1a0] uses xmm0 saved at S+0x50.
  After the logger and level checks, level 1 passes S in rcx to slot
  +0x28. Level 5 instead passes S in rdx to +0x18.
* At 0x60a0fb9 ImmutableDBOptions::Dump calls Header with al=0.
  The rate format at 0x95b490 agrees with options/db_options.cc.
  A null manager yields zero, otherwise the return from its +0x40
  slot goes to rdx. Header saves rdx at S+0x30, skips all eight XMM
  saves and passes S in rdx to logger slot +0x18 if non-null.

Names and field meanings are inferred from the licensed source, format
strings and prior linked build. The checker decodes four PC-relative
FDE ranges and independently hashes and compares the corresponding
dep-native-libraries-01.json windows against the earlier
RE-002-node115-rocksdb-snappy-source-link/linked-code.bin. All 5,399
bytes agree without masks. The new evidence is the cursor and argument
mapping across both call edges. No new coverage is claimed.
Changing Log's GP offset to Header's 16 or moving its overflow pointer
back eight bytes to the return address fails separate instruction checks
on in-memory copies after the hash checks.

The C++ code can produce this ABI independently of bindgen. The target's
build dependencies, generator version, any actual execution of the
adaptor during generation, and dynamic logger implementations remain
unresolved. No node execution or gate change.

## Replay from repository root

Python 3.12.14, Capstone 5.0.7 in x86-64 mode and pyelftools 0.33.
The isolated run used an identical work/probe.py from the read-only
checkout root to resolve the prior linked file. The Rust test runs
separately on the host (tested on macOS arm64 with rustc 1.95.0).
The vendored library emits a lifetime spelling warning.

```sh
P=research/work-items/RE-002-node115-local23-peeking-take-while-proof
python3 -B "$P/verify.py" >work/recheck
diff -u "$P/offline.log" work/recheck
export TMPDIR="$PWD/work"
rustc +1.95.0 --crate-name peeking_take_while --crate-type rlib src/node115-db/vendor/peeking_take_while-0.1.2/src/lib.rs -o work/libpeeking_take_while.rlib
rustc +1.95.0 --edition=2021 "$P/fields.rs" --extern peeking_take_while=work/libpeeking_take_while.rlib -o work/fields
work/fields >work/fields.log
diff -u "$P/fields.log" work/fields.log
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```
