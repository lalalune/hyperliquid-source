# RE-011 #3917 · Bridge2 deposit vote entry on Linux x86-64 #115

Can one independently compiled Rust function replace the entire deposit vote
entry in offline interpretation, with its original helper interfaces and
both caller-visible return paths?

Base 2014a59d0c9c9b36d5c2e21766adff8f8faa6645. Static input
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The local #3917 bridge packets and the 3/4 catalogue entry support an open
identity task. This FDE was absent from the generated comparison table.
The seed catalogue has no inferred address seeds. No hosting lookup.

## Replay from repository root

Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, rustc 1.95.0
(59807616e 2026-04-14). No Cargo dependencies. Only a temporary relocatable
object is built. Neither the object nor the captured ELF runs natively.

```sh
p=research/work-items/RE-011-node115-m-bridge-a
python3 -B "$p/replay.py" >work/m-bridge-a.log
diff -u "$p/offline.log" work/m-bridge-a.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The build within replay is equivalent to

```sh
rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj -Copt-level=3 -Coverflow-checks=yes -Crelocation-model=static "$p/deposit.rs" -o work/deposit.o
```

## Observations and prior work

The .eh_frame FDE and work/index/node-115-fde.tsv agree on
[0x44d6400,0x44d667c). Calls at 0x283cd48 and 0x285ed03 use the
relative slot 0x64e6a30. The earlier
[return proof](../RE-011-node115-part-bridge-06-proof/) checked a source
model against interpreted return images. The
[vote oracle](../RE-011-node115-bridge-deposit-votes/) interpreted native
votes. The [report](../RE-011-i3917-bridge-deposit-report/) and
[decision](../RE-011-i3917-bridge-deposit-decision/) bodies have separate
comparisons. This packet reuses the two MIT interpreter harnesses.

New here is the entire caller as a Rust object function, including both
map paths, the guard order and both decision sites. Replay applies its
five R_X86_64_PLT32 fields with S+A-P using the four separately identified
callee addresses. No target bytes or instruction masks enter the build.
The interpreter reads the placed candidate from an in-memory overlay.
All its internal branches stay within its own decoded instruction set.
The flat search follows the first decision in object order, unlike #115.
The target copies the returned decision from stack to output, whereas the
probe passes output+8 directly on the unfinished path.

136 differential cases compare call traces and all 104 output bytes with
helper hooks checking arguments, including the two finished-map forms,
empty tree, six event kinds, pruning equality and amount limits. All 146
target and 121 candidate instruction starts are visited across these cases.
With the original interpreted helper graph and the vote harness's existing
runtime stubs, both produce all 1,105 oracle rows. See offline.log for
raw counts, hashes and three rejected mutations. The two target mutations
change inclusive comparisons and the object mutation corrupts None.

## Inference and limits

The event and report layout, tree result, opaque context words and error
range are ABI models. The reserved error variants constrain Rust niche
selection. Only the observed discriminants and fields are claimed. A
finished hit requires report membership, then records a vote but suppresses
the decision. A miss forwards the decision. The helper declarations are
offline linkage boundaries, with no claim of safe native interoperability.

521 versus 636 bytes, 121 equal at identical offsets after placement.
Size and instruction layout remain unresolved. No registerable candidate,
new identity bytes, gate change, helper rebuild or whole-node claim.
