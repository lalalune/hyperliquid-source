# RE-001 #3906 · Foundation vote map collection at 0x3cc0bb0

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the independently compiled VoteGlobalAction collector explain all
three indexed dispatches and the cleanup edges despite its length miss?

## Observations

In [0x3739a70, 0x3739e3d) and [0x3744b40, 0x3744ffc) the calls
at 0x3739c7e and 0x3744de8 both reach [0x3cc0bb0, 0x3cc3032).
The collector checks lengths 0 and 1 separately and compares the length
with 21 at +0xdc before selecting the small sort or the indirect sort
at +0x2422. Adjacent row pointers advance by 304 at +0x126.
The first comparison subtracts 20 from the two leading words and
maps underflow to 77. The in-range indices 0 through 112 select
signed offsets relative to 0x7b87b4. The other two tables begin at
0x7b8978 and 0x7b89c0 with 18 and 6 entries.

[RE-001-node115-alt-vote-maps](../RE-001-node115-alt-vote-maps)
reported a branch inversion and different block order. We reused
its licensed probe with the existing locked dependencies. Two fresh
builds give 9,343 bytes against 9,346 in the target. Only 1,037 bytes
are equal at identical offsets before the three-byte target tail.
No window is registered. [offline.log](offline.log) retains both body
hashes, raw LSDA bytes, all table entries as object/target offsets,
and all 68 call instructions with their displacement classes,
destinations and object names.

## Comparison and interpretation

Start from the function entry, every table slot in order and the
landing pads in the two call-site tables. Require a one-to-one
mapping of instruction offsets after traversing two forwarding jumps.
Object +0x1256 jumps to +0x3ac. Target +0xaee jumps to +0x1251.
The object jne at +0x1250 and target je at +0x124b exchange their
taken and fallthrough edges. Both paths reach corresponding blocks.
This accounts for 1,861 paired instructions and one forwarding
instruction on each side. All other direct jumps must retain the
same condition and point to the paired successor. Check exact
encoding for nonbranches except the last four bytes at the 71
ELF relocation fields. No block sorting or byte rewriting is used.

The three PC32 references resolve to the three table bases.
Each of the 137 object table relocations must name the collector
section. Subtract its offset within its own table from the addend.
Pair that instruction with the one computed from the target's signed
entry. For each call require the same landing action and mapped
landing pad, including uncovered calls. The 34 PLT32 and 34 GOTPCREL
fields give 30 distinct destinations for 30 distinct object names.
The imported bcmp and _Unwind_Resume names are checked. Other slots
resolve through RELATIVE or point directly to FDE starts.

The graph supports the probe's ordered duplicate check on a 304-byte
vote row. Rust type names and value layout remain inferences. The
probe uses stand-in values. Consistent bindings do not establish
callee identity. Exact block order, CFI, recursive callee bodies,
linked data and full component identity remain open. The similar
collector at 0x2d9b800 receives no credit here.

## Reproduction and controls

Run from the repository root on Linux x86-64 with rustc 1.95.0,
LLVM 22.1.2, Python 3.12 with assertions enabled, Capstone 5,
pyelftools and GNU c++filt. The build is locked, offline, ThinLTO
with overflow checks, 16 codegen units and v0 symbols. Use two
fresh directories. No built or captured executable is run.

```sh
p=research/work-items/RE-001-node115-foundation-vote-collector-cfg
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$p/build.sh" "work/vgraph28-$i"; done
python3 -B "$p/compare.py" work/vgraph28-{1,2} >work/vgraph-repeat28.log
cmp "$p/offline.log" work/vgraph-repeat28.log
```

The verifier checks instruction boundaries at both ends, rejects a
flipped first instruction and a flipped condition on the inverted
edge, and rejects redirecting the first table entry to the second.
