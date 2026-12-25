# RE-009 #3910 • EVM directory collector at 0x23702c0

**Result.** The reconstruction matches the complete 273-byte function and
109 associated unwind bytes. The proposed window is a Storage dependency
(`rust-alloc`), consistent with the second EVM collector at `0x5b722c0`.

- Linux x86-64 `hl-node` #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- RE-009, issue #3910, component `storage`. Integration input `9eea34cf50`
  with staged Storage changes. Static ELF analysis and offline Rust builds.
  Only newly compiled Rust tests ran.
- Question. What does the direct callee of `node115-fde-deptwin-23b0180`
  do, and can a real Rust object predict every linked operand?

## Observation and interpretation

The root `0x2bacad0` sets `edx = 2` at +0x83 and calls `0x23b0180` at
+0x88. This [map collector](../RE-009-i3910-other-drops/README.md)
calls `0x23702c0` at +0x13. These are the only inbound references found for
the two callees within the scan below. The [other EVM root](../RE-009-i3910-evm-hub-owners/README.md)
takes the parallel route `0x57c42d0 → 0x5162610 → 0x5b722c0`.

The [decoded prediction](disassembly.txt) begins with the niche check at
+0x0f. Tag 3 returns a vector with zero capacity, pointer 8 and length zero.
The other path allocates 16 bytes, renders the borrowed String and shard
with the five-byte `{}/{}` template, then passes this new String to
`OwnedDbDir::new`. The row stores the shard at +0 and the returned pointer
at +8. Capacity and length both become one. On unwind the cleanup writes
length zero before releasing the vector and resuming the exception.
Allocator failure uses alignment 8 and size 16.

[collector.rs](collector.rs) models the return as
`Vec<(RocksDbShard, Arc<OwnedDbDir>)>`. An explicit capacity branch and
safe `Vec::extend` produce the matching body. The same mapping with
`collect()` produces the 288-byte sibling. Only `Some(EvmState)` is observed
at this call chain. The Rust tests also exercise the other two variants,
empty input, a reserved path, repeated slashes, UTF-8 and ownership through
the last handle. The original source spelling and exact generic instantiation
remain inferences. This work adds no first-party denominator or runtime claim.

Names in existing registrations can describe layout matches. For example,
`0x294a910` carries a boxed-error conversion label, and `0x22ff1a0` has an
anonymous vector element type. Here the String formatter is identified by
the row's argument, the compiler reference and the pad thunk. The vector
release reaches the directory Arc drop through `0x64e2100 → 0x1697d00`.
The formatter at `0x1696db0` has previously been associated with
`ExchangeKind`. Its three literal branches spell Exchange, Rpc and EvmState.
Existing Foundation entries and their labels are unchanged.

## Placement and rejection checks

[export.py](export.py) extracts full STT_FUNC bodies, RELA entries, the
literal definition and call-frame records from relocatable objects without
reading the node. [compiler.json](compiler.json) retains those raw records.
Before placement, [placement.py](placement.py) removes the entire collector
and its trailing alignment up to `0x23703e0` from the visible text and FDE
list. The address comes from the parent call. Placement uses no operand
from the missing body. This is a single-body holdout. The earlier map
study used a visible row builder, so the two studies are separate tests.

The fresh standard collector matches all non-field bytes of `0x5b722c0`.
The compiler field sequence associates the following references. GOT targets
come from ELF relocations. The resume stub also resolves to the named
`_Unwind_Resume` JUMP_SLOT.

| Offset | Operand | Role and resolution |
| --- | --- | --- |
| +0x38 | 0x64df480 | jemalloc malloc → 0x6355830 |
| +0x63 | 0x294a910 | local String Display → Formatter::pad |
| +0x79 | 0x64e2078 | shard Display → 0x1696db0 |
| +0x85 | 0x43aa84 | compiler template `c0 01 2f c0 00` |
| +0x95 | 0x64df6e8 | format_inner → 0x141e3a0 |
| +0xa0 | 0x64e20c0 | OwnedDbDir::new → 0x16961b0 |
| +0xe9 | 0x64df498 | allocation error → 0x141e264 |
| +0xff | 0x22ff1a0 | local vector release |
| +0x107 | 0x63f0a50 | resume PLT |
| +0x10d | 0x64df4c0 | panic in cleanup → 0x1680cab |

For the two local copies the sibling identifies families of equivalent
functions. The independently compiled 20-byte formatter and 240-byte
cleanup are placed at every visible FDE of the corresponding length using
the sibling helpers' resolved destinations. This yields 63 formatter copies
and five directory vector releases. The census records dynamic relocation
pointers and decodes candidate direct `call`, direct `jmp` and RIP-relative
`lea` instructions from their containing FDE starts. Exactly one copy per
family has no remaining incoming edge. Selecting these two assumes that
the unreferenced equivalent bodies were retained for the omitted references.
This inference is conditional on the scan, which cannot exclude unrecognized
indirect references. The final unmasked comparison tests the selections.

[records.json](records.json) contains all candidates, witnesses, raw differences
and eight rejection results. Borrowing either local sibling address fails.
The closest formatter fails too. Withholding the references to one more
copy makes each family ambiguous and the selector refuses it. A missing
field and a bad addend are both rejected. A one-codegen-unit control using
`empty().chain(shard)` also emits 273 bytes. Its placed body differs at 157
bytes, and its CFA and exception table differ.

## Comparison

| Region | Compared result |
| --- | --- |
| `0x23702c0..0x23703d1` | 234/273 raw before linking, 233/233 outside the ten four-byte fields, 273/273 after placement |
| `.eh_frame_hdr` at `0xbc35d4` | 8/8 |
| `.eh_frame` at `0x10fdd74` | 68/68 |
| `.gcc_except_table` at `0x213868` | 33/33 |

[verify.py](verify.py) derives the header index by sorted insertion and
the FDE address from the preceding record. It aligns the preceding LSDA's
end to four and checks the successor's address. Both neighbors
(`0x236ff70`, `0x23703e0`) share the CIE at `0x103d604`. The placed CIE,
personality, complete CFA including padding, call sites, filters and LSDA
agree. The three records in [unwind.bin](unwind.bin) exclude alignment gaps
and the shared CIE. [placed.bin](placed.bin) has SHA-256
`497d863e5e59751ccd0c491c88616a9d6bca057dc89235dcd5e99fcedc2cc69f`.
No final comparison masks are applied. The callers, helpers, linked
addresses outside this function and whole executable remain separate work.

## Reproduction

Run from the repository root with the verified target in its artifact path
and Python 3.12 with Capstone 5.0.7. The fast replay checks all retained
predictions and controls.

```sh
packet=research/work-items/RE-009-i3910-dep-twin-callee
(cd "$packet" && sha256sum -c MANIFEST.sha256)
python3 -BO "$packet/verify.py"
```

For fresh compilation use x86-64 Linux, rustc and Cargo 1.95.0, gcc-13,
GNU ar, the vendored sources and an empty scratch path. The script takes
a copy of the EVM hub manifest, checks the updated path lock digest, and
uses the repository's `node115-db` and tikv-jemallocator 0.6.0 with ThinLTO
and overflow checks. The export comparison ignores only Rust symbol hashes,
LLVM private suffix hashes and anonymous symbol hashes. It keeps every
instruction byte, RELA kind, offset, addend, role and unwind byte.

```sh
out=work/i3910-dep-twin-callee
bash "$packet/build.sh" "$out"
python3 -BO "$packet/export.py" "$out"
python3 -BO "$packet/verify.py"
```

The [offline log](offline.log) records the one-job Boat 09 build, two tests
and fresh export and replay. It replaces the local scratch prefix with
`<scratch>` and retains the vendored shlex and tikv-jemallocator warnings.
