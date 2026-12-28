# RE-001 / #11362 · Rolling file appender construction at 0x156f680

Proposed owner for this one utility is foundation / vendored-crates / log4rs.
Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main `3a2ab957b183a2955a8848616ff36a956d078d9c`. All addresses are ELF VAs.

## Evidence

The issue lists an older log4rs lead. [Original excerpts](original.log)
preserve RE-015's descriptor map insert label and RE-002's trace up to the
saved policy arguments. The [cleanup study](../RE-002-i3929-rolling-appender-cleanup/)
identified the output table. [Replay](comparison.log) connects the receiver
inside the callee to the object paired with that table in the caller.

* The indexed FDE at 0x10525d8 spans [0x156f680,0x15709e9), 4,969 bytes.
  The caller passes rsp+0x20 in rdi at 0x15a4a8a..0x15a4a8f before
  0x15a4ab4. The callee saves this output pointer at rsp+0x70.
  It saves rcx/r8 and installs them at rsp+0xb0/+0xb8, offsets +40/+48
  from the local object. The incoming table is 0x63ffc28.
* At 0x15705fc rdi points at rsp+0x88 and rsi at object+64.
  R_X86_64_RELATIVE at 0x64e1300 selects RollingFileAppender::get_writer.
  On rax == 1 the code writes rdx at output+8 and 1<<63 at output+0.
  The fast unlock path drops the local via 0x156aec0. The caller branches
  away on the same sentinel at 0x15a4ac0.
* On the other branch after fast unlock, seven 16-byte lanes move from
  the receiver into the output at 0x157067e..0x15706de. All seven then
  move from caller rsp+0x20 to rsp+0xc0 and into the 112-byte allocation
  retained in r15. At 0x15a4b8f rbx receives 0x63ffc70 (size 112, align 8).
  Its +24 and +32 relocations select RollingFileAppender Debug and Append.
  On the empty branch, **the caller** stores r15 and rbx at 0x15a4c10
  and 0x15a4c13 alongside the byte key at 0x15a4c09.

## Inference and limits

The utility constructs a fallible RollingFileAppender value. The later
container write belongs to its caller. The exact builder symbol, generic
arguments, original crate revision and all error paths remain open.
The three helper identities use relocation-qualified catalogue rows with
target body hashes verified. No new Rust match, masks, whole-ELF claim,
registration or gate change. Next compare a licensed log4rs builder
specialization against the complete FDE.

## Reproduce

Run from the reference root with this packet added. Tested on Darwin arm64
with Python 3.12.14 and Capstone 5.0.7, x86-64 Intel syntax. Static only.
Both extents decode linearly to their ends. Only selected paths are traced.
The initial local replay used an unsupported mmap.index and failed before
checking helpers. The corrected replay uses mmap.find.

```sh
P=research/work-items/RE-001-i11362-115-remaining-11362
grep -n '156f680' research/work-items/RE-015-node115-second-structure-readers/README.md research/work-items/RE-002-node115-dep-vendored-crates-log4rs-proof/README.md | diff - "$P/original.log"
python3 -I "$P/replay.py" | diff - "$P/comparison.log"
(cd "$P" && shasum -a 256 -c MANIFEST.sha256)
```

Four negative controls require rejection of a one-byte-short FDE,
an eight-byte receiver shift, the policy table substituted for the output
table and the Debug target substituted for Append.
