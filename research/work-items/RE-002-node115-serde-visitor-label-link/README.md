# RE-002 · Serde visit_bytes across compilation units

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The [previous GOT study](../RE-002-node115-serde-visitor-got-link/) showed
that the visitor in an indirectly invoked numeric routine can identify
a second visitor in the same dispatch. Across compilation units the methods
can share a type description and use entirely different tables, formatting
thunks and error constructors. Can an independent local visitor supply
those missing addresses?

[The offline replay](rebuild.py) predicts 172 previously unplaced
visit_bytes methods. All **21,487 bytes** match the [rebuilt functions](linked-code.bin)
without masks. Before placement 18,264 bytes matched. The 80 earlier
default and 92 earlier layout records cover exactly the same ranges.
No new addresses, boolean methods or u8 witnesses receive credit.

## Witnesses and ordering

1. Of 4,493 unresolved methods, withhold all 977 visit_bytes methods.
   Reserve the 2,100 unresolved visit_u8 methods as possible local
   witnesses. The [prior direct edge decoder](../RE-002-node115-serde-visitor-link/)
   identifies outside callers. Check a RIP-relative indirect dispatch
   through an aligned GOT slot with a RELATIVE relocation. Require a
   single visit_bool method in the second caller. Decode the printable
   Expected description from its verified table and formatter.
2. Collect nearby visit_u8 references to the same description within
   the preceding study's one MiB locality interval. Reconcile the
   complete compiled source and five fields of each witness. Verify
   the table, Display thunk, Unexpected formatter, error template and
   constructor separately. The index contains 826 byte-slice candidates.
3. Require exactly one shared description. Group those candidates by
   description and increasing code address. Begin a new group when the
   next code address is more than 64 KiB away. Require as many distinct
   local binding tuples as functions. Pair functions by address with
   tuples by vtable address. Each tuple must belong to that function's
   original set. These constraints select 142 singletons and 15 pairs.
4. Before any recipient comparison, fix all assignments from the witnesses.
   Compute the five signed displacements from the original source field
   offsets and addends. Changing one destination by eight bytes breaks all
   860 controls. The [report](linked-comparison.json) retains every accepted
   field assignment and its two witnesses. There are no rejected proposals
   under this rule.

The rules were developed using this artifact. A shorter 4 KiB grouping
distance proposed 165 assignments and got the RawSignatureTracker function
at 0x283e470 wrong. That negative result remains in the report. The 64 KiB
choice also reproduced the same 172 placements in exploratory groupings
with 256 KiB, 512 KiB and one MiB gaps. This is a layout hypothesis for this
binary. A description alone cannot establish a unique type or the original
build configuration. The remaining methods stay open.

## Offline replay

Use the three locked harnesses from the direct edge study and its populated
Cargo cache with Rust 1.95.0, GNU objdump, Python and Capstone 5.0.7.
The [Serde license](SERDE-LICENSE-MIT) accompanies this packet. Omitting
the build directory uses retained compiler output. Neither the node nor
the harness programs execute.

```sh
p=research/work-items/RE-002-node115-serde-visitor-label-link
python3 -B "$p/rebuild.py" --build-dir work/visitors-build
python3 -B "$p/rebuild.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
