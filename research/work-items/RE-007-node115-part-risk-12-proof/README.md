# RE-007 #3916 • #115 margin range result frame

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The tested source is the commit containing this packet. Boat review began
on 2f595b75da23335a110a9ba310425353710f28f2 and continued through main
updates. The commit parent identifies the integration base.

## Scope and observations

The risk catalogue assigns src/node115-margin-tree-range to this component.
Its single lib.rs used std BTreeMap/BTreeSet for synthetic nodes, validated
tree links, searched leaf gaps and walked parents to select the last row.
outer_range_edges erased the distinction between invalid and empty.
The new frame.rs uses those tree routines and models the raw output of
0x3cd80d0 for both storage forms. No new dependency. The separate
node115-margin-range exposes flat prefixes and node115-risk-margin-table
already has generic range iterators and matched partition helpers. Neither
iterator contents nor Option alone describe which output words survive.

frames.log contains the complete wrapper disassembly and selected xrefs.
The two callers at 0x38b532d and 0x38b54dd pass tags 2 and 0 and test
the result tag before loading tree pointers 24 bytes apart. Wrapper facts:

* 0x3cd810a requires unsigned strict order for two excluded bounds.
  0x3cd812e rejects reversed other finite pairs. 0x3cd81dc writes only
  word 0 (zero), including before inspecting the representation.
* NEG overflow at 0x3cd813a identifies 1<<63. A missing root clears only
  words 1 and 4 besides tag 2. A present root passes out+8 to 0x35c14a0.
  Its empty exit at 0x35c17ba clears the same pointers. 0x35c17ce writes
  both complete (node, zero, index) triples. A separator hit can span two
  different leaves even for a singleton query.
* Flat lower excluded and upper included call 0x4550ee0 (through).
  The opposite pair calls 0x45510d0 (below). See the wrapped seam
  comparisons at 0x4550f11 and 0x4551101 and the prior
  RE-007-node115-risk-margin-table helper proof. Equal ranks zero all
  three physical indices at 0x3cd8204, even for a nonzero logical gap.
  Otherwise subtract capacity once if needed, then split only for a
  strictly positive excess at 0x3cd822a. The scaled addresses at
  0x3cd8234 use 40-byte rows. Tag 1 plus four pointers leave words 5–6
  untouched. For head 2, capacity 3, base 800 and two equal 8s straddling
  the seam, [8,8] yields [880,920) and [800,840). (8,8] yields four 800s.

## Evidence

Change types: non-ui

Test results: Linux x86_64, rustc 1.95.0, Python 3.12, Capstone 5.0.7,
pyelftools 0.32. Run from checkout root with work/ present.

```sh
make doctor
make verify
p=research/work-items/RE-007-node115-part-risk-12-proof
m=src/node115-margin-tree-range/Cargo.toml
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$m"
cargo +1.95.0 test --offline --locked -j2 --manifest-path "$m" --release
cargo +1.95.0 clippy --offline --locked -j2 --manifest-path "$m" --all-targets -- -D warnings
python3 "$p/verify.py" > work/r12-frames.log
cmp "$p/frames.log" work/r12-frames.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Six Rust tests per profile include an 81-pair wrapped
matrix, corrupted dimensions, zero capacity, stale output, missing root,
invalid pairs and an internal separator. verify.py reads six actual
.eh_frame records and their CIE encodings, checks seven direct calls,
walks the wrapper CFG and checks 20 structural call-site/store signatures.
These count syntactic alternatives, including infeasible paths. An initial
count by destination merged distinct lower and upper calls into 16.
The indirect cold exit at 0x3cd828c is excluded from returning paths.
The verifier builds and runs only the independent library and probe.
It compares six seven-word frames with decoded store locations and
immediates, using manually derived register values for the fixtures.
Both a relaxed unsigned guard and a shifted null store are rejected
after digest verification on private byte copies.

Runtime logs: frames.log and tests.log are offline outputs. No target execution.

## Inferences and limits

The header and bound names are inferred. Stable valid storage, nondecreasing
live keys, nonoverlapping output and valid bound variants are premises.
Ring checks are offline safeguards. The linear validation pass and logical
binary search do not reproduce the helper access order. Inactive words
are observed via synthetic sentinels and have no defined payload meaning.
The static comparison does not solve branch predicates or emulate instructions.
Tree search details rely on RE-007-node115-margin-tree-range. Insertion,
conversion, malformed native behavior and margin arithmetic remain outside.

No new registration candidate. The 450-byte wrapper is a semantic result.
Exploratory optimized rustc builds of the existing risk-margin-table main
without its allocator in work/ produced 2867 bytes at -O and 439 at
-Cllvm-args=-inline-threshold=125, neither a match. No normalized comparison,
compiler provenance, relocation, panic-target, whole-node or gate claim.
