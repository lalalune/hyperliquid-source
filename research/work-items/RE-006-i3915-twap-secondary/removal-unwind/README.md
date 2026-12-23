# RE-006 #3915 · Which TWAP removal cleanup paths agree?

Orderbook, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2fbe341173b161355d9992ac3e058aefd1ae8ff1. MIT. Static comparison.

## Reproduce

From repository root with Python 3.12.3, Capstone 5.0.7, pyelftools
0.32 and rustc 1.95.0. The optional work/elf3915 holds pyelftools.

```sh
mkdir -p work
d=research/work-items/RE-006-i3915-twap-secondary
PYTHONPATH=work/elf3915:$d/ring-call-closure python3 -B "$d/removal-unwind/check.py"
(cd "$d/removal-unwind" && sha256sum -c MANIFEST.sha256)
```

Two clean rlib builds of the parent's secondary.rs and mymap.rs use
[the same flags and input paths](../ring-call-closure/replay.py).
No Cargo or node execution. Use --write to regenerate records.json.

## Evidence

The [ring comparison](../ring-call-closure/README.md) left exception
metadata open. [records.json](records.json) retains compiler sections,
linked and captured records, complete FDE ranges (ELF VA, end exclusive),
LSDA rows [start, length, pad, action, call offsets] relative to each
body and 40 direct calls with target bytes. The four removal functions
call a collector, a dying_next cursor and _Unwind_Resume. Each collector
has five calls to its corresponding cursor and two to _Unwind_Resume.

| Removal | Collector | Cursor | Protected cursor call → cleanup (removal offsets) |
|---|---|---|---|
| 0x4ddcd70 | 0x5b90180 | 0x51e11e0 | 678 → 800 |
| 0x4ddbc50 | 0x5b82600 | 0x51e11e0 | 678 → 800 |
| 0x4dde450 | 0x5b80b40 | 0x51e78c0 | 742 → 876 |
| 0x4ddfa30 | 0x5b91300 | 0x51e78c0 | 742 → 876 |

## Implementation and comparison

One shared 32-byte CIE matches after placing the indirect personality
reference to 0x64efa28 (RELATIVE addend 0x5cad7b0). FDE fields are
CIE distance at +4 and signed PC-relative code and LSDA references at
+8 and +17. Calls use destination minus next PC. No masks. Six of ten
distinct FDEs match after placement. The two live removals have four
extra trailing zero bytes and different length fields. Both cursors
have DW_CFA_advance_loc2 at +54 with operand 0x35d versus 0x2b6.
From offset 11 these select the identical pop sequence at +872 in
Rust versus +705 in #115. This is an actual code layout difference.

Six of ten LSDA excerpts match over their compiler lengths. All four
collectors differ at byte 6 only. Their first protected call starts
three bytes earlier in #115 and its protected range shrinks from nine
to six bytes. The landing pad stays fixed. All subsequent rows agree.
The comparison checks instruction boundaries and retains unprotected
call differences. [offline.log](offline.log) includes the two-build
result. Single-bit changes at each byte of exact records break equality.
A changed pad in each table fails decoding or row comparison.

## Results and limitations

These are local exception and call observations. The allocator, personality
implementation, transitive cleanup behavior and full ELF remain open.
No new registrations or gate changes. Next compare the collector and
cursor code using the allocator call boundary seen in #115.
