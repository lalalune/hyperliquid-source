# RE-001 #3906 · Global vote destructor at 0x36ddf40

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 0420e8eabf. What explains the nine-byte miss for the cleanup
shared by both foundation global vote readers?

## Observations

From 0x3739a70 the direct calls at 0x3739cd6 and 0x3739da0 reach
[0x36ddf40, 0x36de254). From 0x3744b40 the corresponding calls are
0x3744e7d and 0x3744f69. The destructor subtracts 20 from the first
word, selects 77 on underflow and takes the return path above 109.
It dispatches via 110 signed offsets at 0x79bf90 to 30 distinct
instruction boundaries. The [raw log](offline.log) includes every
slot in index order, both LSDAs, all 31 call and tail-jump bindings
and the results of two builds.

The repository [vote map probe](../RE-001-node115-alt-vote-maps)
produces three copies of the same 779-byte VoteGlobalAction destructor
in each build. They agree on the code, fields, jump offsets and LSDA
after ignoring LLVM's local symbol suffixes for name comparison.
474 bytes match at identical offsets in the 788-byte target.
There is no qualifying byte window.

## Two differences and their limits

* Slot 94 reaches +0x212. The compiled movabs loads 0x8000000000000014.
  The target loads 0x8000000000000000 then ORs in 20, adding four
  bytes. The comparison with the word at +8 overwrites the flags.
  Equality returns. Otherwise the tail call reaches 0x36dfda0,
  consistent with the probe's optional ValidatorL1VoteAction.
* Slot 80 reaches target +0x24a. The second capacity load is at
  +0x268 from object field +48. Target +0x26c copies and negates
  the word, then branches on overflow or no carry. This skips the
  free for exactly the high-bit sentinel and zero. Compiled +0x268
  uses test and signed jle, five bytes shorter. These agree for
  capacities 0 through 2^63−1 and the sentinel. For malformed words
  2^63+1 and 2^64−1 the target takes the free path and the compiled
  code skips it. The checker models these branch outcomes statically.
  No behavior on malformed runtime objects is assumed.

Of 227 object and 230 target instructions, 224 pair outside those
sequences. The checker requires exact bytes for ordinary instructions,
maps branch destinations with the two observed length changes, and
excludes only the four-byte displacement of each of 32 compiler
relocations. It checks every table entry, rejects redirecting slot 80
to 94 and pairs call-site range endpoints, landing pads and actions.
The 25 distinct compiled names bind consistently to 25 targets.
That does not establish their recursive identity. Unknowns include
callee semantics, full CFI and data identity, type names, exact
code generation and the rest of the ELF. No gate change.

## Reproduction

From the repository root, Linux x86-64, rustc 1.95.0 and LLVM 22.1.2,
Python 3.12 with assertions enabled, pyelftools, Capstone 5 and GNU
c++filt. Reuse the collector packet's two fresh locked offline ThinLTO
builds with overflow checks, v0 symbols and 16 codegen units. No
captured or built executable runs.

```sh
p=research/work-items/RE-001-node115-foundation-global-vote-drop
g=research/work-items/RE-001-node115-foundation-vote-collector-cfg
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
for i in 1 2; do bash "$g/build.sh" work/vgraph28-$i; done
python3 -B "$p/compare.py" work/vgraph28-{1,2} >work/repeatvdrop29.log
cmp "$p/offline.log" work/repeatvdrop29.log
```
