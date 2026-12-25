# RE-007 #3916 · Six spot order routing wrappers

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference commit `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Static comparison of the complete ELF VA ranges below, ends exclusive.
Each Rust symbol now has the target FDE's length. Each matches outside
its compiler relocations. None is raw-equal.

| Node FDE | Ordinary callee | Reply at | Prior Rust | Node and new Rust | Raw equal | Equal outside RELA |
|---|---|---:|---:|---:|---:|---:|
| 0x22e7620..0x22e7ace | 0x2c3a5e0 | +0 | 1123 | 1198 | 1160 | 1154/1154 |
| 0x22e7ad0..0x22e7f7e | 0x2c3b470 | +16 | 1235 | 1198 | 1160 | 1154/1154 |
| 0x5af0760..0x5af0bd1 | 0x558bb80 | +16 | 1082 | 1137 | 1086 | 1077/1077 |
| 0x5af0be0..0x5af1051 | 0x5591ce0 | +16 | 1082 | 1137 | 1086 | 1077/1077 |
| 0x5af1060..0x5af14d1 | 0x558cc90 | +0 | 994 | 1137 | 1086 | 1077/1077 |
| 0x5af14e0..0x5af1951 | 0x5590380 | +0 | 994 | 1137 | 1086 | 1077/1077 |
| **Six functions** | | | | **6944** | **6664** | **6616/6616** |

The [separate-reset](../RE-007-risk-spot-route-twins/) and
[inline-reset](../RE-007-risk-spot-routes/) packets retain the earlier
extent mismatches. [check.py](check.py) reuses their caller addresses,
branch and projection checks. [callees.py](callees.py) checks selected
producer and destructor instructions independently of the wrapper bytes.

## Evidence

Two direct callers per route are decoded from their FDE starts. All 235
instructions per separate-reset wrapper and 227 per inline-reset wrapper
decode on both sides, with internal jumps landing at instruction starts.
After the preliminary call, a negative first extra word skips planning.
The three planners at 0x2bb2ec0, 0x547d430 and 0x547d910 each write
a reason at +8 with tag 3, a flag at +8 with tag 2, or a replacement with
tag 1. The tag-3 path discards the reason. Only the tag-2 path forwards
the flag. Ordinary lookup checks order +40 against state +160, uses
32-byte rows at the pointer in state +152 and selects by order +48 XOR 1.
Equality takes the bounds path. Adjusted orders bypass this lookup.

On the replacement path the planners write nine bytes at +16 as 1 then 8.
The caller moves them as 8 then 1. Bytes +26..+31 carry details on action
2. A client tag of 1 at +50 selects sixteen bytes at +51. The three
trailing words are at +72, +80 and +88. The adjusted callees at
0x2c31c70, 0x55746e0 and 0x5573d40 read the captured extra at +72,
three words at +168/+176/+184 and a 20-byte user at +192. After the call
to 0x369d2c0, one return path writes a variable byte at reply +2 and
tag 0x1a3 at +0. The routing wrappers replace this pair with 0xf1 and 12
on the adjusted path. The original reason does not survive.

Seven aligned vector copies select the ordinary reply at +0 or +16.
In each pair the ordinary callees pass the corresponding output address
to the same inner operation, respectively 0x22e8390, 0x5af2180 and
0x5af3990. On the examined success paths the prefixed variants clear
the first 16 bytes. On an error 0x2c3b470 copies all 112 bytes from
stack +0xb0 to output +16, then writes prefix words 1 and 0. The two
other prefixed callees write tag 0x186 at +16 on an error path.
Cleanup at 0x2c92600 tests both prefix words before testing tag 0x1a2.

The first pair passes through 0x2c74c60. The remaining four inline the
reset. They clear state +0x7bc and pass a copied user to 0x51d3200
with state +0x16e8 (0x5af0760/0x5af1060) or +0xb78 (the other two).
Both the separate reset and 0x51d3200 compare 20-byte keys through
the dynamic memcmp slot 0x64dfb50. Both reset forms report 9 through
0x64e4ea8 to 0x4524e40. The ordinary and reset source locations name
`l1/src/spot_clearinghouse/cl_trait.rs` at 637:28 and 626:41. Bounds
references name `l1/src/spot_meta.rs` at 590:25.

## Implementation and comparison

[route.rs](route.rs) uses owned Rust closures to distinguish the borrowed
ordinary user and flag from the adjusted values moved into the callback.
The nested planning result shares its discriminant with optional lots.
The ordinary result uses either an uninhabited outer error or a second
payload. The inline adjusted result owns a fallible receipt with a vector of
648-byte events. This preserves an unwind path through the result destructor
when insertion or reporting fails. The separate hook exposes a tag, a cause
and 109 opaque bytes. These types and names are layout hypotheses.
Only valid Rust representations are modeled.

[bodies.bin](bodies.bin) concatenates six unmodified STT_FUNC bodies.
[records.json](records.json) preserves offsets, hashes, raw differences,
RELA entries, references, projections and both unwind records.
The only excluded fields are 50 PLT32, 18 PC32 and 14 GOTPCREL operands,
each four bytes with addend -4. The checker pairs each field with a decoded
operand, validates its source symbol or location and independently computes
the linked destination. The six routes use zero source displacements.
The PLT jump at 0x63f0a50 resolves through 0x64ee178 to _Unwind_Resume.
No branch, register, padding byte or instruction is normalized in the bodies.

The four inline unwind records agree. The two other objects have four
additional trailing DW_CFA_nop bytes each. CIE, CFA program, personality
and LSDA agree after that padding distinction and ordinary pointer resolution.
Each in-memory one-bit flip at all 6944 source and 6944 target positions
failed validation. All 328 masked target mutations would have passed
byte masking alone. Controls also reject 410 field edits, 12 truncations,
opposite projections and incorrect inline state offsets.

## Reproduce

Use Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Cargo 1.95.0,
Python 3.12.3 and Capstone 5.0.7 at the repository root. Use the exact
relative source path below for Rust Location data. [build.sh](build.sh)
uses the existing spot keyed refresh Cargo.lock offline for tikv-jemallocator
0.6.0. Both object runs use edition 2021, -O, overflow checks, 16 codegen
units, saved temporaries and a no-op linker. The checker requires both
objects to repeat the function bytes, fields, references and unwind data.
The initial export used `--write` on the checker.

```sh
p=research/work-items/RE-007-risk-routes-115
out=$(mktemp -d work/spot-routes-115.XXXXXXXX)
rustfmt +1.95.0 --edition 2021 --check "$p/route.rs" "$p/fixtures.rs"
bash "$p/build.sh" "$out"
bash "$p/build.sh" "$out" --test
python3 -B "$p/check.py" "$out" > "$out/check.log"
cmp "$p/offline.log" "$out/check.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[offline.log](offline.log) includes both raw byte streams and selected
helper disassembly. [build.log](build.log) records the compiler, lockfile
digest, dependency warnings and 27 passing tests. The repository prefix
was replaced with `./`. Only [synthetic Rust fixtures](fixtures.rs) run.
They cover negative and empty extras, both sides, bounds, both ordinary
projections, active payloads, error causes, duplicate keys and event drop.
A separate stress case forwards 0xa5 as a flag. The observed writers
use 0 and 1. No captured node or visor execution.

## Results and limitations

Helper lengths remain unequal. In particular the compiled adjusted-result
destructor is 257 bytes, while 0x562da70 is a 32-byte dispatch. The
67-byte extra destructors match outside their allocator references and
receive no new credit. The preliminary, planning, ordinary, adjusted and
separate reset adapters stand in for unresolved operations. Probe Locations
refer to this source. The original type names, remaining payload variants,
helper and data identity, dynamic adapter vtables outside the compared
bodies, linked placement and complete node equivalence remain open.
No progress gate is requested. Next determine which owned fields after
the first vector make 0x5625690 a separate receipt destructor.
