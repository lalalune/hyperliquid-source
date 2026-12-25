# RE-008 #3926 · Direct membership calls in the weighted vote reduction

Consensus, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 1b666c8e873b923cd85eaa2c55a6a74fc66b97b3. MIT, static comparison.

## Reproduce

Run at repository root with rustc 1.95.0 (59807616e), GNU binutils
2.42, Python 3.12.3, pyelftools 0.33 and Capstone 5.0.7.
Only the independently rebuilt tests execute.

```sh
d=research/work-items/RE-008-node115-i3926-pair-a
j=$d/quorum-selection-callees
w=$(bash "$d/quorum-drain-archive/build.sh")
bash "$d/quorum-weight-join/build.sh" "$w"
bash "$d/quorum-fold-join/build.sh" "$w"
bash "$j/build.sh" "$w"
python3 -B "$j/check.py" "$w" >"$w/selection"
cmp "$w/selection" "$j/trace.log"
"$w/a/ring/cases" --test-threads=1
```

## Evidence

The sibling fold replay is required to reproduce its full trace. Its selected
build has a 358-byte predicate, a 502-byte tree step and a 5-byte ring
trampoline. Starting from the sibling total.rs probe, build.sh inlines
the one-expression ring wrapper and uses a base inline threshold of 195
with four units. Both builds produce identical archives and objects.
The chosen flags are experimental. No original build flag inference.

The predicate's PLT32 at +120 identifies the exact selected definition.
Its +73, +129 and +166 calls resolve to one tree step. The +423 call now
resolves directly to VecDeque::binary_search_by. All five ring references
and the selected fold's +291 reference reach the memcmp slot 0x64dfb50.
The tree's two failure paths reference the same navigate.rs records as
the total fold in the earlier build. The checker follows the compiler's
data relocations into the string pool and checks both records and path
against target bytes and RELATIVE destinations.

## Implementation and comparison

Complete readelf FDE ranges in ELF VA coordinates, exclusive ends.
trace.log records compiler and target bytes, SHA-256 and every RELA
operand. Each placement uses destination minus four minus field VA.
No masks. All 1,873 individual low-bit mutations fail equality.

| Function | Range | Raw | Placed |
|---|---|---:|---:|
| Weight predicate | 0x4d3e1a0..0x4d3e30d | 351/365 | 365/365 |
| Selected | 0x4e44c00..0x4e44e03 | 499/515 | 515/515 |
| Tree step | 0x5138730..0x5138946 | 518/534 | 534/534 |
| Ring search | 0x57f54e0..0x57f56ab | 444/459 | 459/459 |

## Results and limitations

tests.log covers the sibling's 13 cases across eight representation
choices including missing keys, saturation and strict threshold ties.
The +320 total definition is 369 versus 669 bytes and excluded from
aligned counts. Local validator source locations differ. No runtime
import resolution, whole-node equivalence, new window credit or gate.
Next separate the total iterator inlining decision from the selected one.
