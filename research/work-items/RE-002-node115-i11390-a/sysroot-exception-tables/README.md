# RE-002 #11390 · Rust unwind tables for matched Linux x86-64 bodies

Foundation dependency evidence only. Node #115 ELF VA coordinates, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
The writer cleanup question extends here to the exception paths of library
code. The release LSDA audit describes native tables and the std table link
packet already binds Once::call code. This comparison independently pairs
published object sections with their actual target exception tables.

## Evidence

Change types: non-ui

Test results: On Linux x86-64, two static runs produced identical output.
Use Python 3.12.3, pyelftools 0.33, Capstone 5.0.7, GNU ar 2.42 and the
official Rust 1.95.0 x86_64-unknown-linux-gnu sysroot (MIT OR Apache-2.0).
The log pins rustc, all three rlibs and their sole object members. No new
Rust build, dependency graph or target execution.

```sh
p=research/work-items/RE-002-node115-i11390-a/sysroot-exception-tables
python3 -B "$p/compare.py" | cmp - "$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Of 289 source LSDA references, 38 unique code pairs
give 38 raw-equal, zero adjusted-only and zero differing exception
sections (1,056 bytes, 142 call-site rows, 71 with landing pads).
One is from libcore, 37 from libstd, zero from liballoc. 238 have no
matching code under this rule, four are ambiguous and nine have unsupported
relocations. Archive membership alone does not assign generic code ownership.

Runtime logs: [offline.log](offline.log) preserves every source FDE offset,
candidate exclusions, matched code hashes and raw equality counts, both
exception byte strings, call instructions and landing pad entry bytes.
The final check rejects a first-byte change in each table and code body.
Site tuples are start, length, landing offset and action index. Offsets
are relative to the function except for the action index. For example
Once::call spans 0x5c87d50..0x5c87f6c. FDE 0x13ccad4 points to 0x3ff368.
The virtual call ff5020 at 0x5c87e44 ends the protected interval
[232,247). Cleanup starts at +492 (0x5c87f3c, 4989c6). Its action is zero.

## Implementation and comparison

The two PC32 relocations of the source FDE identify text and LSDA.
Match the full text section at its FDE length against all LSDA-bearing
target FDEs of that length, zeroing only the listed four-byte source
relocation fields on both sides. The log gives offset and ELF type.
No LSDA content selects code. Decode the target LSDA independently, check
site boundaries and pads against the complete instruction stream and require
the entire unrelocated source exception section to match without masks.
For the observed 0x9b type encoding include the four trailing zero bytes
after the type base and verify against the object extent. For 0xff use
the call-site end. Include four-byte alignment padding in both cases.
The next referenced LSDA is an upper bound. Using that distance as the
size initially gave 48 vs 16 bytes at 0x1680d00 and 80 vs 56 at
0x5c87b50. The intervening 32 and 24 bytes are excluded and unclaimed.

## Results and limitations

Controller candidates are the 38 MATCH frame.lsda addresses, lengths of
decoded source hex and data_sha256 in .gcc_except_table, subject to prior
overlap and provenance review (including previous statx work). No new
text credit or gate requested. Placement of code relocations, indirect
targets, type semantics, personality behavior and whole ELF remain open.
Next compare CIE and FDE instruction programs for the same bindings.
