# RE-005 #3929: complete Body9 vector-writer compiler comparison

- Component: serialization; worker 4. Static analysis only.
- Target: Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `01ac48f53bb66a2b1113cc4adce5dc2330199499`; pre-commit main
  inspected at `60903ab09f9b391b119211d42f43c56793bb2669`. Existing commits remain unchanged.
- Complete original ELF-VA FDE: **0x581d360..0x581dc24, 2,244 bytes**.
- Claim: full-function compiler comparison, **relocation-qualified only**;
  no linked identity, production codec completion, registry or gate change.
- New work is MIT; comparison types and writer model reuse this repository's
  MIT `RE-005-node115-serialization-forward-frame-encoders/harness/` sources.
  No inferred proprietary source or target bytes are used to produce code.

## Missing proof and observations

The earlier forward-frame packet compares Body9's size writer at 0x581dc30,
not this vector-writing twin. The two-pass-sequence packet establishes the
call at **0x58233c9**, inside FDE 0x5823210..0x582347d. This increment closes
that missing complete caller-body comparison. Current main's RE-005 packet
READMEs and byte-window registries had no comparison for 0x581d360; the seed
catalogue has no inferred-address seeds. The mapped inventory includes the
sizing twin and outer wrapper but does not enumerate this writer.

`observations.json` preserves the target/body/input hashes, full actual FDE,
60 direct CFG edges, all 30 calls, 12 callee FDEs and hashes, the incoming call,
all compiler RELA records, and the original jump table. `target.asm` is limited
to this one complete function. Every branch destination and all nine computed
jump destinations are decoded instruction boundaries.

The niche dispatch selects a nine-entry signed-relative table at **0x935adc**.
All arms write their one-byte tag before payload processing:

| Tag | Observed payload order after tag |
| --- | --- |
| 0 | helper 0x59681d0, then 0x5967060 |
| 1 | helper 0x4fb65f0 |
| 2 | helper 0x59681d0, then 0x5966b90, then 20 raw bytes at input+0xb0 |
| 3 | helper 0x59681d0, then 0x59676c0 |
| 4 | u64 prefix from input+0x90, helper 0x5966a30, then niche-selected 0x51ffde0 or 0x58263c0 |
| 5 | helper 0x59681d0, then 0x5b561e0 |
| 6 | helper 0x59681d0, outlined helper 0x5b5b360 at input+0x50, then 20 raw bytes at input+0x88 |
| 7 | dereference input+8, write count from referenced+0x20 as u64 varint, copy count bytes from referenced+0x18 |
| 8 | write input+0x28 as u64 varint, then 32 raw bytes at input+8 |

The scalar writer is 0x5822910. Reserve branches call 0x5963a10 with
alignment/element size 1 and additional count 1, 20, 32, or dynamic byte length.
Tag 7 skips memcpy for zero length. Its indirect slot **0x64df508** is an actual
`R_X86_64_GLOB_DAT` binding to **memcpy**, not an inferred function address.
After helper calls, discriminant 8 continues; other results propagate the error
payload without later writes. Earlier writes are not rolled back.

## Rust reconstruction and comparison

`body9_vec.rs` reuses the independently authored size-model layouts, specializes
the writer, and recovers tag 6's **56-byte outlined tail** and separately aligned
20-byte suffix. The older flat size-model fields put that suffix four bytes
earlier; they do not reproduce this writer's call boundary. Type names such as
Body9, PairTail and SigRef remain descriptive inferences.

`lib_vec.rs` reuses the existing VecWriter model and makes fixed array encoding
inline, as observed in the target. The first four-CGU flat candidate was 2,357
bytes; the outlined-tail candidate without inline array encoding was 2,214.
Neither was accepted. With both observed boundaries represented, two serial
builds produce identical complete **2,244-byte** unlinked function sections.

- **2,152/2,244 raw bytes equal**; raw body equality is false.
- **2,120/2,120 non-relocation bytes equal**, with zero differing instructions.
- Exactly **31 actual four-byte RELA operands** (124 bytes) are excluded from
  that second comparison: 29 direct calls, one jump-table reference and memcpy.
- Every excluded operand has its target destination checked against an explicit
  helper/table/slot map. Callee boundaries and hashes are retained separately.
- The compiler's nine table relocation addends reproduce all target branch
  offsets. This closes the table-content dependency beyond masking its address.
- No operands are placed, copied into the compiler body, or inferred as equal
  just because they are masked. `compiled.hex` is the unchanged compiler section.

The payload-helper bodies deliberately remain opaque ABI stand-ins, inherited
from the earlier comparison model. They are **not** independently reconstructed
by this packet and their placeholder output is never treated as wire evidence.
This is a complete caller-body comparison, not an executable full Body9 codec.
There are no production crate, dependency, Cargo.lock or shared-file changes.

## Reproduce and verification

From repository root, offline on the assigned Linux x86-64 checkout:

```sh
make doctor verify > work/worker4-doctor-verify.log 2>&1
make reproduce > work/worker4-reproduce.log 2>&1
python3 -B research/work-items/RE-005-i3929-serialization-rebuild-body9-writer/replay.py
make verify > work/body9-writer/final-verify.log 2>&1
```

No-argument replay writes only ignored `work/body9-writer/replay/`. `--write`
explicitly regenerates this new packet's original exports. Builds use rustc
1.95.0 (59807616e 2026-04-14), edition 2021, opt-level 3, overflow checks,
v0 mangling, ThinLTO, four CGU partitions and LLVM threads capped at two.
Builds run serially; CARGO_BUILD_JOBS=2. Static tools: GNU binutils 2.42,
Capstone 5.0.7, pyelftools 0.33. Exact commands are in replay.py.

Replay verifies two identical builds and all static claims. Below the whole-file
hash guard it rejects a bit flip at **each of 2,244 body-byte positions**, including
masked call operands, and each of nine table entries. Host-only Rust tests exercise
only tags 7 and 8: 11 integer boundary vectors and eight byte-vector lengths,
each with four capacities and a pre-existing three-byte prefix (76 cases).
Boundaries include 250/251, 65535/65536 and 2^32-1/2^32. Empty input, prefix
preservation, ordering and 32-byte suffix controls are included. Three separately
compiled mutations (wrong tag, omitted hash, reversed integer/hash) all fail.
No captured code, signing or signature-helper stand-ins are executed.

`offline.log` contains actual compact replay output; `validation.json` records
check scope. Doctor reports analysis-ready but exact-rebuild-not-ready.
The first authorized fetch succeeded; a concurrently attempted duplicate fetch
failed on shallow.lock. No lock was removed. The later pre-commit fetch succeeded.
Full repository suite/catalogue checks are assigned to the coordinator.

## Remaining gaps

There is no independent placement of these 31 relocations, integrated linker
layout, helper-body equivalence, allocator/OOM proof, unwind-metadata comparison,
full-message runtime test, or application-type attribution. Valid tag-7/8 tests
are not proof of native invalid-memory behavior or errors from opaque helpers.
No full-scope gate change is requested. Next: replace the outlined 0x5b5b360
stand-in with its independently compared 56-byte-tail implementation and close
its error/result ABI and downstream calls.
