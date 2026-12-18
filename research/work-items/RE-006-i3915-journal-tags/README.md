# RE-006 #3915 · How does a book journal record change during flush?

Orderbook, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 8fd44d014f. Static, partial. No new windows or gate request.

## Target observations

Each row is one full .eh_frame FDE, end exclusive, in ELF VAs. The verifier
decodes every instruction and checks selected direct xrefs from FDE starts.
The second spot witness for each is the corresponding group cancel at +0x23f
in [disable-quote](../RE-006-i3915-disable-quote/README.md).

| Extent | Example caller + offset | Stride | Tables | Consumer |
|---|---|---:|---|---|
| 0x593a7a0..0x593b2e3 | 0x54a7160 + 0x9ad | 696 | 0x93705c | 0x5b65890 |
| 0x593b2f0..0x593be33 | 0x54a7c70 + 0x9ad | 696 | 0x9370a0 | 0x51f9c70 |
| 0x593be40..0x593cac6 | 0x55c49c0 + 0x23b | 712 | 0x9370e4 | 0x51fa7a0 |
| 0x593cad0..0x593d756 | 0x55c46c0 + 0x23b | 712 | 0x937128 | 0x5b65c60 |

All four read the first word at +0xd0 and branch away on 11. The normal
selector subtracts 2, substituting 7 on unsigned borrow. The first pair
spills the difference and repeats the conditional selection on cleanup.
The second spills the selected index. Each normal table has nine signed
little-endian displacements relative to its base. Each cleanup table begins
36 bytes later, has its own base and eight entries, and defaults on indices
above 7. RIP-relative table references occur at +0x14c/+0xa5c for perp
and +0x11b/+0xba1 for spot. No behavior for arbitrary malformed tags is
inferred. Offsets below are relative to each FDE start.

| Input word | Perp arm | Spot arm | Output evidence | First possible cleanup call, perp / spot |
|---|---|---|---|---|
| 0,1 | +0x299 | +0x330 | full copy / retained r12 | 0x59485b0 / 0x594ac40 |
| 2 | +0x15c | +0x130 | immediate 2 | remainder 0x594c310 / 0x594d4d0 |
| 3 | +0x2ca | +0x3f8 | immediate 3 | 0x59545c0 |
| 4 | +0x207 | +0x274 | immediate 4 | 0x5957340 |
| 5 | +0x24d | +0x2d5 | immediate 5 | 0x59480c0 / 0x594a240 |
| 6 | +0x1af | +0x19c | immediate 6 | 0x5949290 / 0x594b2c0 |
| 7 | +0x3b9 | +0x453 | immediate 7 | 0x5955290 |
| 8 | +0x40b | +0x514 | row and new pair | 0x594af20 / 0x594c490 |
| 10 | +0x85d | +0x985 | 9 at +0x88b / +0x9a2 | default 0x5948b60 |

Numerically 9 also selects slot 7. This observation does not establish a
valid input with tag 9. The unshifted arm passes the base address for
cleanup. The other individual drops receive base +8. Flags can skip
individual calls. Slot zero starts directly at remainder cleanup.

For input 8 the observed copy lengths are 632 and 648. The perp calls at
+0x771 and +0x789 resolve via R_X86_64_RELATIVE to 0x448a370 and
0x4487910. The first result in rax/rdx survives the second call. The row
goes to rsp+0x3a8 and the two words to +0x620/+0x628, followed by another
word at +0x630. Spot calls 0x3c118e0 and 0x3c0dea0 at +0x8a6/+0x8c5,
reloads the first row word at +0x8cb, then writes the output at +0x260
with the pair at +0x4e8/+0x4f0 and another word at +0x4f8. Slot 7
instead sources the existing pair at +0x7b0/+0x7b8. The consumer calls
are at +0x38c and +0xad4 respectively.

## Inference and independent Rust test

[journal.rs](journal.rs) models a move from an input enum to a second
enum with one fewer variant. The largest variant begins with a two-value
flag. Rust 1.95.0 constructor IR puts the flag at the start, uses 2..8
and 10 for the other input variants and 11 for Option::None. Removing
Pending changes Saved from 10 to 9 and the Option sentinel to 10.
The latter sentinel is a compiler prediction only. The model inserts two
words after the row in Pending and retains the available metadata.
Names stand for layout hypotheses. Unused fields, padding and business
types are unknown. The payload widths in constructor IR are preserved
in [comparison.json](comparison.json) along with the original object
bytes, RELA tuples, raw tables, sampled instructions, hashes, and all
same-offset mismatch positions. No target bytes enter the compiler.

The static dispatch probe leaves three Rust imports unresolved. They model
fallible phases around the move and omit the actual book lookup, checks,
updates and consumer. The lexical match produces nine normal and eight
cleanup entries in each build. Its cleanup selector decrements the index
at +0x527 before comparing to 7, defaulting on slot zero. This differs
from both target pairs. Both dispatch objects are 1,550 bytes against
2,883 or 3,206. [offline.log](offline.log) compares only common offsets
and records both lengths. The unmatched tails are 1,333 or 1,656 bytes.
No shifted alignment, padding, field substitution or credit is applied.

The input drops reproduce the non-RELA bytes at 0x5947550 and 0x5948db0.
Only the 696-byte output reproduces those at 0x5945ff0. Trying 712 there
leaves 24 differences outside the fields. Wrapping an existing enum in
an 88-byte extension produces the same constructor tag and length for
Nested but 54 non-field differences at 0x59545c0. Giving the extension
to the Plain variant instead reproduces the non-field bytes. This does
not uniquely identify its source layout. Inline and Inline_copy probe
one helper twice. These comparisons do not add to earlier
[release evidence](../RE-006-i3915-book-event-release/README.md).
The RELA column counts the union of four-byte object fields for diagnosis.
No linker resolution, new CIE/FDE or LSDA comparison, vtable closure,
or full data and callee verification is claimed.

## Reproduce from repository root

    p=research/work-items/RE-006-i3915-journal-tags
    rustfmt +1.95.0 --edition 2024 --check "$p/journal.rs"
    python3 "$p/verify.py" >work/journal-tags.log
    diff -u "$p/offline.log" work/journal-tags.log
    (cd "$p" && sha256sum -c MANIFEST.sha256)

To regenerate the two outputs use `python3 "$p/verify.py" --write >"$p/offline.log"`.
The verifier pins the earlier MIT allocator and payload definitions by
hash and builds in temporary directories under work/. No Cargo graph or
network is involved. [verify.py](verify.py) contains the full invocations.
The log records tool versions. Both widths build twice at opt-level 3,
PIE, checked overflow, ThinLTO, four CGUs, three LLVM threads, with matching
selected object bytes, relocations, constructor results and jump offsets
across runs. The wrapper control builds once. Only independent Rust host
tests execute. Each build checks size and offset boundaries, insertion with
zero and maximum words, and paths that bypass insertion. The verifier
also flips one bit in every byte of the eight tables independently and
rejects all 272 corruptions against the observed offsets.

Next resolve the row mutation and result pair independently at the two
indirect call pairs before reconstructing the stateful arms. Component
identity and the full extent denominator remain open.
