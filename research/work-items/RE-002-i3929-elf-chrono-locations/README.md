# RE-002 #3929 · Chrono panic records and formatting queues

RR04 ELF integration, foundation allocation, vendored-crates dependency.
Linux AMD64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 21e3416e6a plus the linked dependency comparisons. Static only.
All addresses are ELF virtual addresses with exclusive ends.

## Evidence

Can a single linked Chrono build explain the panic Locations and the
other RELRO records used by the same functions? The comparison starts
from dynamic relocation slots, without target symbols. In .data.rel.ro
look for a single aligned RELATIVE word pointing into .rodata, length
1..399 and two u32 values in 1..99999 and 1..4999. Require a .rs path
under the observed z_vendor/chrono/src prefix. All 167 candidates match
the [historical partition](../RE-002-node115-data-objects/) by start,
extent and class. [records.json](records.json) gives VAs, path bytes as
text, line and column, source offsets, relocations and decoded load sites.

| RELRO family | Distinct extents | File bytes equal | Bytes with zero prior comparison in that audit |
|---|---:|---:|---:|
| Chrono Locations | 167 | 4,008 | 2,592 |
| Item arrays | 11 | 1,536 | 1,152 |
| String slice arrays | 26 | 3,952 | 3,760 |
| Rust vtables | 8 | 352 | 32 |
| std thread/local.rs Location | 1 | 24 | 0 |
| Union | 213 | 9,872 | 7,536 |

Only the first row is registered. There are 127 distinct Chrono
coordinates across 19 path addresses. [probe.bin](probe.bin) stores
132 compiler records because some paired users select different copies.
All 467 dynamic pointer words in the union are zero on disk. The 6,136
other bytes agree. Both images have RELATIVE records at the same object
offsets. The probe also has R_X86_64_64 records resolving to its own
destinations. Target addends and the source path prefix are observed
inputs. Equal storage does not establish every callback's identity.

The remaining rows come from every other RELRO reference among the
paired callers. Some were already studied outside the audit, including
the [date and time arrays](../RE-002-node115-chrono-rfc3339-item-arrays/),
[month suffixes](../RE-002-node115-chrono-month-suffixes/) and
[formatter copies](../RE-002-node115-deps-wave-chrono/). The historical
zero column is specific to that snapshot. No additive whole-ELF claim.

## Queue boundaries

At 0x1621f30..0x16230f4 the StrftimeItems iterator has 13 PC32
references to nine arrays. The rebuild uses Chrono 0.4.38
`src/format/strftime.rs` lines 419–448 and 483–566. A 24-byte Item
stores a variant at +0, and a string Item has pointer and length at
+8 and +16. The [offline log](offline.log) gives each array's raw bytes
(R), the three leading bytes of every Item (I), resolved pointers (D)
and the exact caller displacement offsets (P). The following directive
names are inferred by matching the declarations and instruction operands.

| Directive | Base | Items stored | Queue address |
|---|---|---:|---|
| %r | 0x6404738 | 7 | 0x6404750 |
| %D | 0x6404828 | 4 | 0x6404828 |
| %F | 0x6404888 | 4 | 0x6404888 |
| %R | 0x64048e8 | 2 | 0x64048e8 |
| %T | 0x6404918 | 4 | 0x6404918 |
| %v | 0x6404978 | 4 | 0x6404978 |
| %x | 0x6404b28 | 5 | 0x6404b40 |
| %X | 0x6404ba0 | 5 | 0x6404bb8 |
| %c | 0x6404c18 | 13 | 0x6404c30 |

For example, 0x1622799 loads 0x6404750, 0x16227a0 stores it at +16,
0x16227a4 loads 0x6404738 and 0x16227b0 sets the remaining length to
six at +24. All four interior queue references advance by one Item in
both images. They receive no separate credit. The other five arrays
store only the tail. The two parse.rs arrays at 0x6404588 and 0x6404648
bring the total to 64 Items and 26 relocated string pointers. These
eleven extents span 38 smaller audit records. Conversely the 12 month
suffixes at 0x64050b0 comprise one 192-byte array even though May has
length zero, pointer value one and no relocation. Each of the other
eleven suffixes matches through its own relocation.

## Callers and gaps

Scan terminal disp32 candidates, then decode from FDE starts and require
seven-byte RIP-relative LEAs. This finds 301 uses in 117 FDEs, with
a witness for each Location. Other addressing forms can be missed.
Require a compiler PC32 field at the corresponding instruction and the
same referenced tuple. The 62 selected callers account for 210 uses
of 161 records. Five OffsetFormat bodies have two matching probe
candidates. Keep the lower source address and count each target once.
The 220-byte ParseError Display at 0x1629b10 references 0x64055e8,
format/mod.rs 446:18. The other eight users of this record remain
unpaired. Six records have no paired complete caller, at 0x63fc130,
0x63fc148, 0x63fc160, 0x6405590, 0x64825d8 and 0x64825f0.

F rows give caller bounds, FDE address, frame result, raw count, hashes,
field offsets/types and symbol. Of 137,677 bytes, 128,972 agree raw and
127,933/127,933 outside 2,436 four-byte fields (890 PC32, 854 PLT32,
692 GOTPCREL). Frames agree for 51 and differ by padding for 11.
All 436 RELRO operands and 13 _Unwind_Resume PLT calls are checked.
The 412 direct .rodata destinations are recorded only.

G rows map 692 uses to 53 GOT slots. Two GLOB_DAT imports resolve to
memcpy and bcmp. One RELATIVE selects the same 256-byte WHITESPACE_MAP.
Fifty others point to 49 functions. Slots 0x64e1ae8 and 0x64e1af8
share a grow_one body. H rows compare complete helpers outside recorded
compiler fields. Of 159 distinct targets (44 also callers), 48/49 GOT,
81/83 direct and 26/27 vtable targets agree outside those fields.

* std environment lookup at 0x5c9a340 is 489 bytes against 519.
* RawVec reserve at 0x474e640 is 127 against 142.
* OffsetFormat at 0x41c9110 differs in eight non-field bytes at offsets
  1571–1576 and 1578–1579. The earlier formatter packet used a different
  build for this copy.
* The tz_info Error table at 0x6405938 has matching drop glue at
  0x162afe0. Its Debug target 0x162bc50 is 1,504 against 1,505.

## The extra byte in the local-zone Debug method

The second link at 0x6405950 selects Debug at 0x162bc50. The current
probe saves r13 and allocates 0x48 stack bytes. The target omits that
save and allocates 0x40. The separate [vendor census](../RE-002-node115-thinlto-std-vendor-census/)
already has a 1,504-byte compiler section. Its 1,328 bytes outside
44 four-byte fields agree with this target. Compare the 44 fields in
instruction order with this probe's 44 fields as a binding hypothesis
(T rows). The 29 .rodata references are classified only. Five PC32
references lead to 0x64078f8, the same [PadAdapter table](../RE-001-node115-foundation-utc-time/collector-clock-error/)
seen elsewhere. Its three write methods agree outside compiler fields.

Of ten calls, eight reach four matching helpers directly. Two use
different indirection. At 0x162bfb9 the target passes the address of a
stack slot to 0x1629680, a nine-byte adapter loading its first word into
rdi and jumping through 0x64e1878. That slot selects 0x5ca7ea0. At
probe VA 0x4a24c the caller passes r14 and calls through 0x146888.
Both destinations beyond the indirection match std::io::Error's
Repr Debug implementation, 1,066/1,237 bytes raw, equal outside its
fields with equal frame. The different call paths remain distinct.
These extra checks are outside the table and helper totals.

## Reproduce

Linux x86-64, rustc 1.95.0, Python 3.12, Capstone 5.0.7, NumPy 2.3.5.
[build.sh](build.sh) uses the [existing lock and probe library](../RE-002-i3929-chrono-delayedformat-census/harness/)
and [probe.rs](probe.rs). ThinLTO, overflow checks, jemalloc profiling
and stats, retained linker relocations. The CGU override applies to the
probe package only. The [four-CGU control](control.log) keeps all 167
records but pairs 57 callers and 151 records. Both settings are probe
choices. Neither image is executed.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-chrono-locations
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in work/chronoA work/chronoB; do
    bash "$p/build.sh" "$d" 4
    mv "$d/base" "$d/four"
    bash "$p/build.sh" "$d" 16
    python3 -B "$p/check.py" "$d" --control >"$d/four.log"
    python3 -B "$p/check.py" "$d" >"$d/primary.log"
    cmp "$p/control.log" "$d/four.log"
    cmp "$p/offline.log" "$d/primary.log"
done
for f in base four; do cmp "work/chronoA/$f" "work/chronoB/$f"; done
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Registration uses `check.py DIR --register` with the storage Location
emitter, then `make catalogue`. The checks reject shifted paths, omitted
and displaced relocations, changed addends, damaged pointer storage,
every mutated Location scalar byte, changed Item tags, truncation and
caller first-byte changes. No code, GOT, table or literal registration.
Nested helper operands and the 55 remaining callers stay open. Next
check the operand bindings inside 0x5ca7ea0 and the pair at 0x41c9110. No gate change.

## Rebuild on 2026-12-22

The probes were built again in another checkout and on another machine
before registration on current main. The checkout path is part of the
probe's strings, so its file digest and link addresses differ from the
first build described above. The checker therefore prints the probe
digest without requiring one, finds probe functions through their pairs
instead of fixed probe addresses, and no longer requires an exact number
of raw-equal bytes in relocation fields. The logs hold this rebuild, so
raw counts in the text above can differ from them by accidental matches
inside relocation fields. All object bytes, pointer slots, nonrelocation
comparisons, helper results and controls are unchanged.
A second checkout at a different path will print other probe addresses,
so compare its log with these in the target columns only.

## Withdrawn windows on 2026-12-23

1 of the objects verified here had meanwhile been registered by other
packets on main. `withdrawn.json` lists each address with the window id
that covers it. The checker still compares all objects, but registers
only the others, so the counts above and in the log are comparison
counts and the registry shard is 1 windows smaller.
