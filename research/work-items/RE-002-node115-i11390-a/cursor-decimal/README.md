# RE-002 #11390 · Where do panic line numbers write their decimal digits?

Foundation dependencies rust-core and rust-std, Linux x86-64 node #115
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 6b5d440e2743039fbecb67f4e68667ab6433a4b8. Addresses are ELF VAs.

## Evidence

Change types: non-ui

Test results: Two identical offline comparisons with Python 3.12.3,
Capstone 5.0.7, pyelftools 0.33, GNU ar 2.42 and published rustc
1.95.0 (59807616e, MIT OR Apache-2.0). From repository root

    set -o pipefail
    d=research/work-items/RE-002-node115-i11390-a/cursor-decimal
    python3 -B "$d/compare.py" | cmp - "$d/offline.log"
    (cd "$d" && sha256sum -c MANIFEST.sha256)

Runtime logs: offline.log records the libcore object and target pairs,
unwind placements, raw instruction ranges, template offsets, stack slots
and RELATIVE addends. Both padding-dispatch and panic-cursor are replayed
against their complete logs including the ThinLTO and adapter prerequisites.
No rebuild, node execution or live input.

Proof of change: The previous padding comparison left both indirect
prefix operations unresolved. For the first panic line attempt the
table is 0x64c2de8. The 39-byte template at 0x434fac supplies four
sequential C0 tags. Argument 1 uses u64 and argument 2 calls Location,
which forwards both writer words at 0x5ca731b..0x5ca7322. Its 8-byte
template at 0x44ddb5 selects the same u32 callback twice for fields
+16 and +20. The names thread ID, line and column are inferred.

## Implementation and comparison

At 0x16805a8 the C0 path stores the full qword 0x60000020, clearing
width. Arguments stride 16 with method at +8. At 0x1680666 the
formatter contains the saved receiver and table. Both unsigned
callbacks pass positive=true and zero prefix length via 0x64dfa00.
With sign and alternate flags clear and width zero, the branch at
0x167ea3a falls through even for a one-digit zero. The call at
0x167ea59 passes sentinel 0x110000 and null prefix. Both branches
at 0x168627a and 0x1686293 are taken. Neither prefix operation fires.
The digit slice instead takes the +24 tail at 0x167ea86 to 0x5ca5a90.
A short copy there updates the position, stores the error, and returns
true to the C0 loop. This is conditional on reaching each argument.

| Complete FDE range | Raw / placed text | Raw / placed frame |
|---|---:|---:|
| 0x1680500..0x16806c0 | 448 / 448 | 46 / 52 |
| 0x1688a20..0x1688b1b | 243 / 251 | 30 / 36 |
| 0x1689420..0x168952a | 258 / 266 | 30 / 36 |

One raw body and two requiring placement. Four fields use destination
or GOT slot minus field VA minus four. CIE and initial PC fields are
placed separately. No masks. Single byte mutations fail equality.
Selecting +32, Vec +24 or Stderr +24 fails the sink check.

## Results and limitations

Retain the dispatch proof without duplicate text registrations.
No full gate, general dynamic dispatch, external memcpy or runtime
claim. Next resolve the displaced 19-byte string callback at 0x5ca7380
whose non-LTO register assignments disagree with this node.
