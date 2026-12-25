# RE-012 #3911 TCP compressor source locations

Transport dependency, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `c7547bfe29508403f24d21644c0f19bd0747e5c9`.
Static offline comparison. No executable under analysis was run.

## Evidence

Change types: non-ui

Proof of change: the [writer placement](../compressor-placement/README.md)
used suffix, line and column to bind panic locations. It left the actual
stored path lengths and path text outside the code comparison. The default
archive build gives 0/27 complete location matches and neither full path
occurs in the ELF. Remapping the compiler prefix to the observed vendor
directory recovers both strings with terminators and 27/27 full records.
All four object code sections remain byte identical to the prior build.

Runtime logs: [offline.log](offline.log) records the three input digests,
remapped object hash, PC32 field VAs with destination and object path
offset, then each location VA, original and remapped bytes, RELA VA and
entry, and both path VAs and bytes. Addresses are ELF virtual addresses.

## Implementation and comparison

[Comparison](compare.py) builds the MIT probe with licensed lz4_flex
0.11.6. It checks every recorded location displacement against the target
in the complete code intervals 0x477e5c0..0x477e6d4, 0x477e950..0x477f036,
0x477f040..0x477f746 and 0x477f750..0x477f8ba. Each object PC32 references
a 24-byte location via addend -4. Its R_X86_64_64 relocation at offset
zero selects the path. Length is u64 at +8, line and column u32 at +16
and +20. The stored pointer is zero. For each path the unique full
NUL-terminated match in .rodata supplies S. The predicted dynamic entry
is (location VA, R_X86_64_RELATIVE, S). All three words must agree.
This is conditional on prior layout and the target vendor prefix.

Test results: two fresh remapped objects agree. Across 58 uses counted
once per distinct destination, 621/648 location bytes become 648/648.
Dynamic entries match 648/648. The strings at 0x449210 and 0x44acb4
match 128/128 including terminators. No masks. All 27 incorrect addends
and 81 individual changes to length, line or column fail.

## Reproduce

From repository root stage inputs per the
[placement packet](../compressor-placement/README.md#reproduce).
Use Python 3.12.3, pyelftools 0.32, GNU ar 2.42 and rustc 1.95.0.
The [build](../compressor-unwind/replay.py) uses edition 2021 rlibs,
16 units, opt-level 3, overflow checks and std, safe-encode, safe-decode,
checked-decode. The only added option is --remap-path-prefix in compare.py.

```sh
p=research/work-items/RE-012-i3911-b-lz4-dictionary/compressor-locations
PYTHONPATH=work/lzproof/py python3 -B "$p/compare.py" >work/lzproof/locations.log &&
cmp "$p/offline.log" work/lzproof/locations.log
```

## Results and limitations

Controller candidate for data evidence on the four existing vendored
windows after overlap review. No new text credit or gate. Matching these
objects does not establish the exact private dependency revision, panic
helper bodies, runtime failure handling or caller identity. Next recover
the match counter extent in the same compilation as the two drivers.
