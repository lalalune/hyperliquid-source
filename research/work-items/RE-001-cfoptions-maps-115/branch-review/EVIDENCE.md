# RE-001 · Which option values reach a store?

Foundation utilities [#3906](https://github.com/lalalune/hyperliquid-source/issues/3906).
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Supplement to [the initializer census](../README.md), following review
of #8781 through #8786 and #8789. All seven heads are ancestors of the
control commit bba92fb740b869ba92a44be713214d188bd68fdb.

## Observations

[Static replay](verify.py) checks 12 whole .text FDE extents against the
registered sources, with zero masks. [Raw output](branches.log) includes
the addresses, SHA-256 values, two nine-entry tables (signed offsets from
0x9786b4 and 0x978650), parser instructions and both 46-entry suffix tables.
These are excerpts from previously registered matches. No coverage credit
is added. The following applies to the built-in arms of 0x60bedc0 and
0x60ba600 after selection. Callbacks can take other paths.

| Tag | Parser at the apply call | Store | Read on emission |
| --- | --- | --- | --- |
| 0 | 0x61d1480 compares the length at +8, then the bytes of true, false, 1 or 0 | byte | byte truth |
| 1 | 0x61d1b90 checks signed 32-bit range at 0x61d1c53 before K/M/G shifts | dword | signed via 0x5f06bb0 |
| 2 | 0x61d1b30 calls 0x61d18a0 then checks signed 32-bit range | dword | same as 1 |
| 3 | 0x61d18a0 uses signed 64-bit conversion | qword | sign bit at 0x60ba8b1 |
| 4, 6 | 0x61d1840 calls 0x61d1540 then rejects a nonzero upper dword | dword | unsigned |
| 5 | 0x61d17d0 rejects upper 56 bits after the same call | byte | zero extended |
| 7, 8 | 0x61d1540 and its tail alias 0x61d1ef0 | qword | unsigned |

The 64-bit conversions accept a decimal prefix and inspect the first
trailing byte for a K/M/G/T shift of 10/20/30/40 bits in either case.
The signed dword arm for tag 1 uses bit tests for G/M/K only. Thus
2097152K becomes INT32_MIN on arm 1 and 4G fails on arm 6. A negative
one is a valid unsigned 64-bit conversion and fails the subsequent
unsigned 32-bit check. Overflow in the decimal conversion takes the
error path before any of these shifts. The [Find-family packet](../../RE-001-find-family-merge-115/README.md)
and [serializer packet](../../RE-001-serializer-115/README.md) supply the
existing helpers. The historical initializer label uint64 for the tag 3
field at ImmutableCFOptions +0x50 is superseded for these two operations.
No exact C++ enum name is inferred.

The row formatter loads the label pointer at 0x5eedbe3. Its format at
0x96c040 starts with %4s, and 0x5eedbba loads 2000 before the call at
0x5eedc20. The libc comparison checks padding, embedded NULs and a final
split UTF-8 character. The bytes API preserves the 1999-byte payload.
UTF-8 and surrogateescape are the Python text policy. The parser models
use ASCII decimal digits and the C locale. Python exceptions, exact
object types and malformed sequence guard behavior are model choices.
This does not establish all custom parsers, allocation failure behavior,
link placement outside the cited ranges or whole-node equivalence.

## Reproduction

From the repository root on Linux x86-64 with the pinned artifact present.
The original packets use work/hl-node-115.bin as a local alias for it.
[Offline log](offline.log) records the tool versions, tests and exceptions.
No node or visor was run.

```bash
export PYTHONPATH=.:tools PYTHONDONTWRITEBYTECODE=1
r=research/work-items/RE-001-cfoptions-maps-115/branch-review
(cd "$r" && sha256sum -c MANIFEST.sha256)
python3 -B "$r/verify.py" | diff -u "$r/branches.log" -
python3 -B -m pytest -q --tb=short $(cat "$r/tests.txt")
for t in composite_destructor_50de0 ts_gate_ops compaction_data_row find_family_merge serializer
do
  python3 -B "tests/test_${t}_115.py"
done
for p in cfoptions-maps optiontypeinfo-maps compaction-data-row find-family-merge serializer ts-gate-ops
do
  python3 -B "research/work-items/RE-001-$p-115/verify.py"
done
```

To reproduce the 11 failing controls, run the same pytest command with
these test files against the four earlier models. The Bash commands
below use an isolated copy of the tests and tools.

```bash
tmp=$(mktemp -d)
mkdir -p "$tmp/tests"
git archive bba92fb740b869ba92a44be713214d188bd68fdb tools | tar -x -C "$tmp"
cp "$r/tests.txt" "$tmp/"
cp $(cat "$r/tests.txt") "$tmp/tests/"
(cd "$tmp" && python3 -B -m pytest -q --tb=short $(cat tests.txt))
```

Two historical checkers return nonzero. The Find-family block_table.txt
diff at 0x6081b05 is the implicit ES segment in GNU objdump output. Both
show f3 48 ab and its raw checks pass. The serializer checker expects
the literal count 179 while its unchanged direct suite runs 241 checks.
The original manifests, excerpts and checkers are retained.
