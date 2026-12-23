# RE-010 #3917 | Withdrawal map promotion into vectors

Bridge, Linux x86-64 node #115 only. The SHA-256 of
`artifacts/node/115/hl-node` is
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source reference `085ee5a923b2fc02d1c4a583a040f53f9c5dda16`.
Static comparison of three calls from the withdrawal tracker and five
cleanup destinations. No gate change or new first-party registration.

## Observations

The [linked tracker](../RE-010-i3917-bridge-linked-decisions/ring.json)
reaches three promotion functions from 0x368c5b0. In each, the direct
call at +44 has its signed displacement at +45. The old linked build
reproduced the parents but its three callees were too short. These are
separate object comparisons of those callees. All addresses below are
ELF virtual addresses and ends are exclusive.

| Parent and field | Callee extent | Source instance | Bytes | Raw equal | RELA fields | LSDA bytes |
|---|---|---|---:|---:|---:|---:|
| 0x388d4b0 +45 | 0x3dd51f0..0x3dd56b9 | withdrawal record collection | 1225 | 1180 | 12 | 48 |
| 0x38930b0 +45 | 0x3db2f90..0x3db33e5 | payload votes collection | 1109 | 1074 | 9 | 36 |
| 0x388cc70 +45 | 0x3daec70..0x3daeedf | voter collection | 623 | 603 | 5 | 16 |
| 0x3dd51f0 +1207 | 0x3d8ca90..0x3d8cb54 | outer deque iterator drop | 196 | 171 | 7 | 32 |
| 0x3dd51f0 +1188 | 0x3d8b9d0..0x3d8ba26 | outer vector drop | 86 | 71 | 4 | 12 |
| 0x3db2f90 +1091 | 0x3d8bbc0..0x3d8bc1e | inner deque iterator drop | 94 | 79 | 4 | 12 |
| 0x3db2f90 +966 | 0x4590880..0x45909a6 | inner deque drop | 294 | 259 | 9 | 48 |
| 0x3db2f90 +1078 | 0x3d8a010..0x3d8a0d0 | inner vector drop | 192 | 168 | 6 | 28 |

The 104-byte outer row copy has a second slice at 0x3dd5310.
After the peel, 0x3dd541f processes four rows per iteration. The normal
and cleanup paths at 0x3dd51f0 share a slice destructor at 0x4531b70
(fields +1055, +1066, +1160). Its iterator drop at 0x3d8ca90 uses
the same destination at +85, +96 and +158. The outer vector drop instead
calls 0x3da3970. The inner collector and its iterator drop both reach
0x4590880, which calls 0x452dd80 four times and 0x4533ad0 once. The inner vector takes a different path. At 0x3d8a010
it visits the field at +32 with 96-byte spacing and calls 0x3d86810 at
fields +46 and +142. Swapping the two Votes drop targets is rejected.
Their separate +312 calls reach 0x4536a60 and 0x3d968f0 respectively.
Both then use +119 to reach 0x3909ff0. These downstream twins have
already been compared in the linked packet and are excluded here.

## Implementation and comparison

[probe.rs](probe.rs) uses the repository's L1Map and the nested fields
of the linked tracker with byte-array address and digest wrappers.
The allocator interface and object reader come from the MIT
[ring-row probes](../RE-002-node115-alloc-ring-row-units/).
The source asserts row sizes of 104, 96 and 32 bytes. Five codegen units
per separate crate reproduce all three converters. Seven produce the
outer vector cleanup. Two on the outer model also give the nested deque
drop. The inner model with two units and just the tree promotion root
reproduces the 192-byte vector cleanup. These are experimental settings.
The original build flags remain unknown.
With seven units the outer and inner collectors shrink to 693 and 649
bytes. With two units the outer collector is 1132 bytes.

[compare.py](compare.py) selects STT_FUNC symbols by generic
collection family and follows the source cleanup references. Only the 192-byte vector cleanup uses
local symbols. Both local copies must agree in code, relocations,
exception bytes and frame instructions, and count once. It removes
the probe crate disambiguator and LLVM promotion suffix for symbol
comparison only. [bodies.bin](bodies.bin) concatenates untouched function
bytes from ELF objects. [records.json](records.json) includes all source
ranges, hashes, calls, relocations and frame data. Complete object symbol
sizes, object FDEs and target FDEs agree. The mask is exactly the four
bytes at each object R_X86_64_PLT32 or R_X86_64_GOTPCREL field with addend
-4. Each masked operand must resolve to the specified destination. The
four GOT slots resolve via target RELATIVE relocations and the unwind
resume stub must import _Unwind_Resume. No data or vtable operands were
observed among the 56 fields.

The comparison checks the CIE except its personality pointer, verifies
the personality indirection to 0x5cad7b0, checks FDE pointers and range
separately, and compares the CFI instructions modulo trailing zero NOPs.
It compares each object exception table at the target LSDA address.
No personality implementation or whole unwind-section claim follows.

## Reproduce

From the repository root on x86-64 Linux, with Python 3 and rustc
1.95.0 (59807616e, LLVM 22.1.2). The probe uses the sysroot and a
repository module directly. No Cargo packages or linked execution.

```sh
p=research/work-items/RE-010-i3917-bridge-withdrawal-collect
mkdir -p work
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare.py" >work/withdrawal-collect.log
cmp "$p/offline.log" work/withdrawal-collect.log
objdump -d --no-show-raw-insn --start-address=0x3dd51f0 --stop-address=0x3dd56b9 artifacts/node/115/hl-node
```

The script builds each configuration twice under fresh work directories
and compares both outputs to the packet. Use `--write` to regenerate the
binary and JSON. Both passes reject swapped promotion calls, swapped
vector and iterator cleanup roles, first and last byte corruption,
shortening, a missing relocation, a changed CFI instruction, a damaged
exception table and a shifted destination for every field.

## Results and limitations

[Offline log](offline.log) records 3605/3819 equal raw bytes and
3595/3595 equal outside 56 fields. Eight distinct target FDEs qualify
under relocation, zero are raw equal. The 0x3dd51f0 comparison adds a
complete rust-alloc body to the withdrawal path. The other seven already
have comparison evidence in the repository. In particular, the 96-byte
row also fits stand-ins and the [voter comparison](../RE-010-i3917-bridge-voter-insert/)
already follows a shared tracker path. Those are overlapping results.
No claim of unique Rust types, additional bridge-owned bytes, one linked
image or component identity. No target execution.

Next compare the complete slice destructor at 0x4531b70 in this build
context and the deeper 0x393b100 map drop. The allocator implementations,
data layout outside this path and full bridge denominator remain open.
