# RE-001 #3906 · Can the empty daily window at 0x3b82e70 be rebuilt exactly?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 694c0768913f165e9e7c7856ad2a987f493ee7f6.
One formerly unregistered complete .text FDE. No gate change.

## Evidence

The leaf at ELF VAs [0x3b82e70, 0x3b82ea2) returns its output pointer
in RAX. It clears bytes 32..48, writes 0 and 8 at +16 and +24, clears
the first qword and writes 86,400,000 and 365 at +48 and +56. The
qword at +8 is untouched. No calls, RIP-relative loads or vtables occur
in the body. The adjacent int3 fill is excluded.

[census.json](census.json) records 12 caller FDEs and the instructions
at each call through the R_X86_64_RELATIVE slot 0x64e27c0. For example
0x4092af6 compares ECX with 2, calling this function at 0x4092b03 on
equality. Otherwise 0x4092b0b..0x4092b4b populates the same 64 bytes,
including the first two qwords from RCX and RAX. At 0x32cf424 the tag
test uses EAX and 0x32cf431 calls the same constructor. These are xrefs,
not additional windows.

## Interpretation and comparison

[daily.rs](daily.rs) models a shared time-window fallback with an empty
VecDeque of 8-aligned elements, absent optional word, one day in milliseconds
and a 365-period limit. The tag-2 branches and untouched optional payload
support this interpretation. Exact element type, meaning of the optional
word, ownership above the shared constructor and nonempty behavior remain
unresolved. Next trace which consumer advances the day and evicts entries.

Two rustc 1.95.0 opt-level 1 builds match 50/50 bytes raw, with zero
relocations or masks. [The retained negative](census.json) at level 3
has the same extent but only 25/50 equal bytes due to store ordering.
This choice of optimization establishes sufficiency for one leaf and
does not establish the target's build profile. The CIE matches exactly,
neither FDE has nontrivial CFI, and there is no LSDA. The object has four
extra zero padding bytes in the FDE. Its length, CIE displacement and
initial PC are outside the CFI comparison. Whole ELF identity remains open.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, pyelftools 0.33.
From the repository root run the following. Only the Rust layout test
is executed. [Offline results](offline.log) include all 50 single-byte
mutations and both end-boundary changes. Use --write with census.py to
regenerate the raw compiler body and comparison.

```sh
p=research/work-items/RE-001-daily-window-3b82e70
python3 -B "$p/census.py"
rustc +1.95.0 --edition=2021 --test "$p/daily.rs" -Copt-level=1 -Coverflow-checks=yes -o work/f5daily/tests
work/f5daily/tests
objdump -d --start-address=0x3b82e70 --stop-address=0x3b82eb0 artifacts/node/115/hl-node
objdump -d --start-address=0x4092af6 --stop-address=0x4092b4b artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
