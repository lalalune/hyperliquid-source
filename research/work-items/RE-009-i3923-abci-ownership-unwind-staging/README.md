# RE-009 #3923: materializer cleanup argument ownership

- Component: abci, state restoration/serialization ownership; no leaf construction.
- Target: Linux x86-64 hl-node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source base: `fbb034bc5` (prior controller commits preserved).
- Latest-main overlap review: `432bf79d6`; existing materializer evidence still
  excludes the landing pad. Initial main inspected at `42a0081a4`.
- Status: static binary observations plus conditional ownership interpretation.
  No implementation identity or completion gate is claimed.

## Resolved question

The materializer's exception cleanup uses three different argument forms:
**18 original input addresses, 10 addresses of staged copies, and one pair
of saved input words**. The prior
[materializer packet](../RE-016-state-materialize-3c2e860-115/README.md)
explicitly excluded this landing pad and only listed its 29 targets. The
[guard staging packet](../RE-009-i3923-abci-ownership-guard-staging/README.md)
covered normal return, not cleanup. This packet closes the caller-side argument
and ordering dependency for all 29 calls, including the complete copied ranges.
It does not reconstruct the cleanup callees.

All coordinates are original ELF VAs. FDE `0x3c2e860..0x3c2f45b` decodes fully.
Its LSDA has these five half-open call-site ranges:

| Protected range | Landing pad | Action offset |
| --- | --- | ---: |
| 0x3c2e860..0x3c2ebfe | none | 0 |
| 0x3c2ebfe..0x3c2ec1b | 0x3c2f2d5 | 0 |
| 0x3c2ec1b..0x3c2f31b | none | 0 |
| 0x3c2f31b..0x3c2f44b | 0x3c2f455 | 1 |
| 0x3c2f44b..0x3c2f45b | none | 0 |

The composer call `0x3c2ec16 -> 0x434b9f0` is the only call in the second
range. Its exception continuation enters the cleanup with the preserved stack
and callee-saved registers. The fourth range covers all 29 cleanup calls; its
separate landing pad calls through GOT `0x64df4c0`. The action chain and that
terminal callee's behavior remain unclaimed. Action offset 1 is not treated as
an ordinary cleanup-only action.

The cleanup first saves the exception pointer from RAX in stack slot +0x10,
reusing storage that held a guard on the normal path. It saves input-derived
RBP/R13 in +8/+0, reusing the earlier context argument slots. It then:

- Passes the two words originally at input +0x2758/+0x2760, staged at +0xc0,
  to `0x3cf0200` in RDI/RSI. These are loaded values, not input addresses.
- Passes addresses of ten stack copies. Their input starts and copied extents
  are `(0, 0xba0)`, `(0xba0, 0x1e8)`, `(0xd88, 0x360)`,
  `(0x1de8, 0xf8)`, `(0x2278, 0xb8)`, `(0x2330, 0xb8)`,
  `(0x23e8, 0x80)`, `(0x2488, 0x20)`, `(0x24d8, 0x20)`,
  `(0x2730, 0x18)`. Six came from memcpy; four from scalar/SIMD stores.
- Passes 18 addresses in the original input through saved pointer slots or
  callee-saved registers. Exact call order, source offset and target FDE/body
  hashes are in `observations.json`.
- Reloads the saved exception pointer for the final call at `0x3c2f450` to
  `0x63f0a50`, the observed unwind-resume PLT entry.

Neither the composer result at stack +0x15b0 nor the input subobject +0x1108
is a top-level argument in this cleanup sequence. This observation does not
establish what transitive cleanup callees may access.

## Reproduce

Run from the repository root, offline, with Python 3, Capstone and pyelftools:

```sh
p=research/work-items/RE-009-i3923-abci-ownership-unwind-staging
python3 -B "$p/replay.py"
python3 -O -B "$p/replay.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

No-argument replay reads files only; it never changes tracked files. The
explicit development option `--record` writes this packet's two observation
files. The local ELF is authenticated before parsing. FDE/CIE decoding uses
hash-recorded repository parsers. The checker derives pointers and byte origins
from straight-line instruction definitions, invalidating SysV caller-saved
registers at calls. It never evaluates state values, executes target code,
emulates target instructions, or calls a captured helper. Complete FDE decoding
and LSDA instruction boundaries prevent a next-start boundary assumption.

`instructions.tsv` retains the staging and cleanup def-use slices, with original
bytes; output-publication instructions are omitted. `observations.json` retains
FDE identity/body hash, LSDA bytes, selected xrefs, 29 callee bounds and hashes,
copy extents, and corruption outcomes. No whole-node xref census is claimed.
Seed records were empty; the component record assigns state/checkpoint handoff
to abci. No inventory or literal interpretation changed.

The replay rejects mutations to all direct cleanup calls and all cleanup memory
displacements, plus relevant earlier staging operands. Mutations to unused
staging definitions are separately reported as outside this ownership claim;
they are not counted as rejected controls. Every call-site-table byte mutation
is rejected, and eight boundary probes check exclusive ends. Exceptions remain
active under Python optimization. See `verification.txt` for actual results.

## Assumptions and remaining gaps

The interpretation assumes ordinary SysV exception register restoration and
callee preservation, successful preceding memcpy operations, valid disjoint
input/stack storage and no hidden alias writes by helpers. Copy extents describe
staging, not inferred destructor read extents. Earlier copying is not an atomic
snapshot. The 29 helper bodies, personality/action semantics, terminal failure
behavior, allocation ownership within fields, and transitive unwinding remain
unresolved. Callee hashes and FDEs authenticate dependencies without claiming
their semantics.

No Rust implementation or byte comparison was attempted; no normalization masks,
transplanted bytes, checkpoint fixture, serializer identity, crash persistence,
whole-ELF equivalence or gate change follows. A concrete next question is whether
the ten cleanup callees consume precisely the staged descriptor types, starting
with the 24-byte input +0x2730 copy passed to `0x392ea10`.
