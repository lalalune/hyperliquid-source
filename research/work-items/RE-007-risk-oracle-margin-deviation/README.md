# RE-007 #3916 · When does the reference oracle clear a price tracker?

Risk, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline 271f9c2323. One **unmatched** first-party FDE,
0x366e7a0..0x366ebd1, file 0x366d7a0..0x366dbd1. This is a distinct
path from the [duration check](../RE-007-node115-reference-oracle-boundaries/).
The Rust object is 1,016 bytes versus 1,073 in the node. No masks,
aligned-byte credit or gate change. Two shared helpers reproduced in
the same compilation are excluded from this registration.

## Evidence

All addresses are ELF VAs. The [risk inventory](../RE-007-node115-risk-function-inventory/)
lists the function as a caller-based lead. Its 0x38bb870..0x38bbd6c
caller has an oracle.rs:335:25 attribution. At 0x38bbb68 the caller
sets tag one, stages the selector and index and calls at 0x38bbbae.
It compares AL with two before reading the two result bytes separately.
The target and compiled disassemblies, caller slice and all seven decoded
calls appear in [offline.log](offline.log).

| Call | Destination | Observed use and interpretation |
| --- | --- | --- |
| 0x366e7fc | 0x64e8cc0 → 0x4209a50 | Owner +64, copied 16-byte key. Result +16 selects policy. |
| 0x366e88b | 0x64e6dc0 → 0x3c43150 | [Margin table resolution](../RE-007-node115-margin-resolver/) using the dword at asset +24. Result +16 supplies a pointer. |
| 0x366e911 | 0x36dae30 | Out-of-range path passes tag 100 and the original index, consistent with error cleanup. |
| 0x366ea2c | 0x35bf030 | [Tree search](../RE-007-risk-oracle-tree-search/) for the price entry. |
| 0x366ea51 | 0x4558710 | [Flat search](../RE-001-i3906-b-tagged-search/) over 72-byte rows. |
| 0x366eb77 | 0x3ce7650 | [Removal](../RE-007-risk-oracle-tracker-remove/) at owner +120, followed by AL = 2. |
| 0x366eba7 | 0x433d930 | Tracker update inferred from the owner field and arguments. Its low byte affects DL. |

Both indirect edges use ELF RELATIVE addends. Mode zero takes a flag
at +17, mode one forces false, and mode two exits before lookup.
For key tag one, the multiplier at 0x366e849, high-half shift and
subtraction compute index modulo 10,000. The unsigned bounds test at
0x366e86e selects a 0.05 fallback (0x459038) on failure. Otherwise
the first deque row or leftmost tree row supplies a byte at value +24
(0x366e9c8), consistent with [max leverage](../../../src/node115-risk-margin-table-serde/src/lib.rs).
Empty cases load 3.0 at 0x459608. The division at 0x366e9db uses
1.0 at 0x4592b0 as numerator. Other key tags retain zero.
Thus a bad index and an empty table have different floors.
A zero tier byte has no explicit guard. Whether such storage is valid
remains open.

The price lookup takes a separate copy of the key. On a hit, a nonzero
request +48 and nonzero value +48 reach 0x366ead5. CMPUNORDSD and the
bitwise selection keep the floor for a NaN policy. MAXSD otherwise
uses the larger threshold. Unsigned min and max convert via 0x451210
and 0x450170. DIVSD and the -1.0 at 0x458dc8 produce the dimensionless
ratio of larger to smaller minus one. UCOMISD and JBE at 0x366eb5d
and 0x366eb61 select removal only when the threshold is strictly larger.
For example, 125 and 100 with leverage four and configured zero go to
update on equality. An empty table with the same prices clears.
Missing or zero prices take the update path. AL then holds the policy
flag. The low-bit operations at 0x366ebae..0x366ebba yield DL = 8
only with that flag set and update result two, otherwise 12.
The seventh call forwards two words in R8 and R9. At 0x433d93e and
0x433d941 its callee saves them in R14 and RBX. On one return path
0x433da28..0x433da3e compares R14 to 10,000,000,000,001 using signed
SETL, ANDs with BL and subtracts that bit from two. Together with the
presence bit staged by the caller, this supports Option<i64> for this
separate argument. The ratio inputs themselves use unsigned comparison.
No monetary scale, time unit or enum name is established by this ratio.

## Implementation and comparison

[evaluate.rs](evaluate.rs) is an independent MIT object probe using
Rust 1.95.0 sysroot alloc (MIT OR Apache-2.0). It uses layout stand-ins,
two external declarations and three non-inlined forwarding functions with
external bodies. These model call boundaries only. The two actual alloc
calls resolve to full raw-equal objects with equal interpreted CFI rows,
338 bytes and eight rows for the tree, 761 bytes and nine rows for the
deque. Seven compiler constant references agree with the corresponding
target data, including two separate uses of 3.0. The host and target
call order agrees. This does not establish ABI identity for opaque types.

The compiled function reserves 0xf8 stack bytes against 0x108 in #115.
The object retains the requested price in R13 while the target spills it.
The capacity reload, key address lifetime and tree-hit branch layout differ.
The interpreted CFI differs too. Neither side has an LSDA. The complete
object and target lengths, hashes, CFI, unmasked object relocations and
helper hashes are in [records.json](records.json). An inclusive comparison
has the same length but fails the strict branch test. Flipping the target
branch, mutating each of seven call and seven literal displacements and
truncating the body are rejected. Ten boundary examples model the observed
arithmetic offline. They are static inferences, without target execution.

## Reproduce

Run from the repository root with work/ present, Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and GNU readelf 2.42. The verifier logs the exact
rustc options, checks two clean temporary builds and uses a no-op linker.
There is no Cargo graph. Initial export adds --write and runs make
catalogue after registration.

```sh
p=research/work-items/RE-007-risk-oracle-margin-deviation
taskset -c 0-3 python3 -B "$p/verify.py" > work/deviation.log
cmp "$p/offline.log" work/deviation.log
taskset -c 0-3 python3 -B "$p/split.py" > work/split.log
cmp "$p/split.log" work/split.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
make verify catalogue-check
```

[Separate lookup builds](split.log) use a generated rlib from the same
source. The 1,091-byte form retains capacity in R13 and spills the price
at offset 0x2c like 0x366e7cc, but to stack +0x20 instead of +0x48.
Testing the stored price for zero first yields 1,069 bytes. Inverting
the result condition as well yields 1,072. Both move update ahead of
clear in the machine code. Neither matches the target branch layout.
Next try moving the policy and update types into the library to test
whether that changes the two result registers and the spill order.
The first-party body, helper implementations, exact unwind and linked
placement remain open.
