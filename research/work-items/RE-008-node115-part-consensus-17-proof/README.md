# RE-008 #3926 · Consensus snapshot history removal on node #115

Linux x86-64 ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision 2f595b75da23335a110a9ba310425353710f28f2. Source hashes are in offline.log.
Python 3.12.3, Capstone 5.0.7 x86-64 Intel syntax, pyelftools 0.32,
rustc 1.95.0 (59807616e). Static analysis only.

## Question and scope

What exactly happens at the flat history boundary when the publisher
removes its minimum? RE-017-node115-validator-snapshot-publication already
identified head advance and length decrement. Its no_std lib.rs models
calendar buckets, owned publication and selected membership via core and
alloc (no Cargo dependencies). Its 12 contract tests exercise logical maps.
RE-010-node115-force-epoch also consumes publish. Neither the owned map
nor its contract tests expose the physical output bytes or cursor.
The catalogue already lists lookup 0x36c8430. Publisher 0x36cab90 and
callee 0x3ceb2f0 had no matching start in the checked byte coverage or
seed records. These are follow-up candidates only.

## Observations

The verifier reads both actual .eh_frame records with their shared zPLR
CIE, decodes both extents and checks every direct jump destination against
instruction boundaries. See flat.asm for exact bytes and operands of the
selected paths. No normalization. The targeted direct xref 0x36cb055
passes rsp+0x28 as output and rbx as store. The caller reads output+8
at 0x36cb05a. Entry guard 0x36caf07 requires length >=1001, and 0x36caf32
stops on length <=1000. The non-tree arm at 0x36cafa0 reads a key at
base + 56 * normalized head. Unsigned jb at 0x36cafcc requires key below
store+0x58. Equality exits to 0x36cb13c.

At 0x3ceb317 NEG overflows only for the high-bit-only word. JNO takes
the flat path otherwise. Length zero branches to 0x3ceb4b4, which increments
that high-bit constant and initializes only stack+8 before the common
output copy. Only output+8 has a defined tag on this path. For nonempty
input the operands at +0/+8/+16/+24 act as capacity/base/head/length.
0x3ceb3ff compares head+1 with capacity and CMOVAE selects the subtraction
on equality too. The stores advance head and decrement length, while RSI
still holds the original index for the 0x38 multiply. The verifier tracks
byte indices from three vector loads plus one qword through stack staging
and the differently split return stores. Output preserves bytes 0 through
55 in order. The flat arm jumps over the tree conversion block.

## Reconstruction and checks

src/node115-validator-snapshot-publication/flat_history.rs models this as
a borrowed row and mutable cursor. It assumes ordered live slots and a
valid head, so one subtraction suffices. Bounds checks are offline input
policy. The test unit tests/flat_history.rs compiles it directly and
compares remaining keys with Store::periodic_publish for five selected
epochs, using the post-insert layout. It also exhausts 1,938 initial
cursors for capacities 1 through 17, checks malformed metadata, and crosses
the signed key boundary while wrapping. The large flat fixtures exercise
the branch predicate without assuming such capacity occurs in production.
An initial lib.rs export failed make verify because RE-017 pins that file.
It was restored unchanged. The new unit has no public crate integration.

From repository root run

```sh
p=research/work-items/RE-008-node115-part-consensus-17-proof
make doctor
make verify
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py"
```

offline.log records the checks and exact Cargo commands, 12 original plus
4 new tests in each profile. The three corruptions change decoded bytes
in memory after digest verification. Strict wrap and inclusive pruning
fail the branch checks. A tail load displaced by eight bytes fails the
independent byte mapping. Test order and timings may vary.

This is a semantic comparison against static operands, without native
execution or compiler-output credit. Tree removal at 0x3711fc0, conversion,
allocation, destruction, pointer validity, unwinding and the reachable
flat capacity range remain open. Next trace insert 0x3cdad90 for the
promotion threshold before attributing large flat fixtures to real stores.
