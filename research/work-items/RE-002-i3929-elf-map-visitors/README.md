# RE-002 #3929 · MessagePack error paths for SmallMap in node #115

Linux x86-64 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
RR04 ELF integration, foundation and vendored-crates. Reference
30be77056b. All addresses are ELF virtual addresses.

Do compiled MessagePack errors independently explain the other
Expected tables for the map that accepts either an object or a list
of pairs? The [JSON study](../RE-002-i3929-elf-map-tables/) has
115 witnesses from 353 rows in the [historical partition](../RE-002-node115-data-objects/objects.tsv.xz)
with zero compared bytes. The [visitor placement study](../RE-002-node115-serde-expected-tables-link/)
checked linked code without rebuilding the tables themselves.

## Evidence

Of 2,696 RIP-relative LEAs to those tables under linear FDE decoding,
2,177 in distinct callers match complete compiled MessagePack default
visitor methods. They reach 351 distinct tables, including all 115
in the JSON study. The difference is **236 tables, 7,552 bytes**,
including 236 RELATIVE slots and 5,664 other bytes. Across the 351
the file bytes agree on 11,232 bytes including 2,808 zero slot bytes.
The audit is a snapshot, so these counts are relative to those two
inputs and may overlap other work.

Each of the 15 compiled caller templates has exactly five relocations.
Let k denote the first operand offset, in bytes from the FDE start.

| Offset | Kind | Verified target |
| --- | --- | --- |
| k | PC32 | 32-byte Expected table |
| k + 22 | GOTPCREL | RELATIVE at 0x64dfed0 to Unexpected Display 0x5c4f380 |
| k + 44 | PC32 | Expected Display dispatch |
| k + 56 | PC32 | 30-byte invalid-type format string at 0x44f07a |
| k + 66 | PLT32 | rmp_serde decode Error::custom |

The format bytes come from an interior symbol at +85 of the compiler
string pool. All three code destinations match their compiled bodies
outside fields. The last two code destinations occur in three pairs.

| Expected Display | Error::custom | Callers |
| --- | --- | ---: |
| 0x2d49fb0 | 0x18be120 | 857 |
| 0x452a050 | 0x3046740 | 431 |
| 0x57a6f70 | 0x4892290 | 889 |

The 16-byte dispatch at each of those Display addresses loads the
method at offset 24. For example, 0x2707dc0 + 35 selects 0x6437b78.
Its single RELATIVE points to 0x2772ff0. The compiler section is
unrelocated zero drop, size 0, alignment 1 and an R_X86_64_64 slot
at +24 with zero addend naming the MapVisitor method. Each of the
three actual methods (161 tables to 0x2772ff0, 29 to 0x36cce90,
161 to 0x5941c70) matches outside its PC32 field at +14, which
selects the compiler's exact 29-byte expectation. The match checks
the observed destination, without predicting placement. The same
compiled table shape can explain multiple copies. Using String keys
and values in a probe gives no evidence for concrete map types.

The 2,187 distinct supporting FDEs including helpers total 269,109
bytes, 228,734 equal before relocation. All 225,397 outside 10,928
four-byte relocation fields agree. The three dispatchers are raw
equal, the others agree outside fields. All unwind records compare
equal under unwind_compare_115. This is data evidence only. All code
ranges already have windows, including the two dispatchers registered
as twins. No new window, attribution change or gate change.

## Reproduce

From the repository root with rustc 1.95.0 (59807616e), Python 3.12.3,
NumPy 2.3.5 and Capstone 5.0.7. The independent [probe](probe.rs)
uses the [Wave 5 map and lock](../RE-001-node115-foundation-smallmap-content-wave5/),
serde_core 1.0.229 and rmp-serde 1.3.0. The script redirects vendored
paths in an ignored copy, keeps release O3, checked overflow, ThinLTO,
16 CGUs and v0 symbols, saves the objects and disables linking. No
captured program or probe is run.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-map-visitors
for d in rmp-a rmp-b; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "work/$d" > "work/$d.log"
    cmp "$p/offline.log" "work/$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Both clean runs gave identical [output](offline.log). O indexes objects.
S records template ID, object, section, k, table and method object/section
pairs and symbol. D gives VA, bytes, slot offset, addend and prior credit.
M follows table to method and literal. F lists start, end, FDE address,
unwind result, source and target hashes, raw-equal count and mask count
and offsets. C identifies caller, template, table, Display and custom
targets. H identifies helper sources. L gives the five destinations
starting with GOT and its pointee, format bytes and count. The checker
rejects a changed opcode, truncation, alignment flip, missing relocation,
shifted addend, adjacent text and the tuple formatter at 0x38db600.

## Limits

There are 519 other LEAs in the scan. Some are the JSON witnesses.
Recursive helper edges, runtime dispatch, caller ownership and addresses
outside this partition remain open. The two remaining tables
0x63fbd20 and 0x64b1e10 are resolved in the [Value study](../RE-002-i3929-elf-value-map/).
