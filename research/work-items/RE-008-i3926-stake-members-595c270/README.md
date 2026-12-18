# RE-008 #3926 · Which addresses does 0x595c270 collect?

Consensus, Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Static inspection and offline Rust builds on f54a69f16d. No captured
or compiled program ran. All addresses are ELF VAs, ends exclusive.

## Evidence

Three calls through RELATIVE slot 0x64e8708 consume this result.
The [replay](offline.log) checks the containing FDEs, machine bytes and
the branches on any tag other than 0x2e. The first FDE also references
node/src/consensus/state.rs at 0x2e0ab42.

| Caller start | Call | Error branch destination |
| --- | --- | --- |
| 0x2e098e0 | 0x2e0a798 | 0x2e0a9d8 |
| 0x2e11b00 | 0x2e11bf5 | 0x2e12be4 |
| 0x2e1b6b0 | 0x2e1ba79 | 0x2e1d171 |

At 0x595c27c the wrapper looks up the stakes through slot 0x64e64b0
(target 0x595e5c0). The error path at 0x595c2c1 propagates the tag and
payload. On success, negation overflow at 0x595c297 selects the tree arm.
The other arm builds two spans stepping 32 bytes per entry. Both converge
on the call at 0x595c38e with output at result+8. The set builder at
0x53458a0 obtains its vector at 0x53458ea. Only the first 20 bytes of
each entry reach it. This is consistent with all keys of the selected
stake map, independent of the stake value. No additional signer,
positive-weight or jail filter was observed in these bodies.

The vector builder takes the tree step at 0x5b874ff and 0x5b876b3 or
walks both ring spans. It starts with at least four slots on nonempty
input, using the saturating successor of the remaining lower bound.
The empty path at 0x5b8776b writes 0, 1, 0. The set builder distinguishes
zero, one, two through twenty and at least twenty-one keys. The last two
cases select insertion sort and the long stable sort respectively.
The bulk-load call at 0x534597c follows sorting for multiple keys.

## Implementation and comparison

[members.rs](members.rs) extends the MIT [batch 24](../RE-008-node115-consensus-identity-batch-24/source/)
model. [build.sh](build.sh) lets the compiler choose whether to inline
keys, adds [size_hint](hint.rs) forwarding to the ring or tree and
uses a separate address sort as in [batch 14](../RE-008-node115-consensus-identity-batch-14/).
All four functions come from one inspection link. The inter-function
edges are checked in both the target and that link.

| Full FDE | Role | Raw equal | Outside fields | LSDA sites |
| --- | --- | ---: | ---: | ---: |
| 0x595c270..0x595c3a0 | Round membership | 297/304 | 296/296 | 0 |
| 0x53458a0..0x5345a3f | Set builder | 381/415 | 379/379 | 4 |
| 0x5b874a0..0x5b877d0 | Key vector | 789/816 | 784/784 | 3 |
| 0x5133940..0x5133b54 | Tree step | 516/532 | 516/516 | 2 |

[bodies.bin](bodies.bin) holds the unmodified STT_FUNC bytes of the
wrapper and key vector. Only the wrapper adds first-party coverage.
The vector is allocated to consensus with dependency rust-alloc.
The set and step are supporting comparisons only. In particular the
existing copy record for the set remains untouched. Its vector and
long sort differ from 0x5345700 at field offsets 0x4b and 0x169.
The [earlier comparison](../RE-008-i3926-consensus-ownership-qc-key-projectors/)
already noted these different bindings. The new evidence connects
them to a compiled round lookup and the selected iterator.

[census.json](census.json) gives every field and destination. Only
four-byte object PLT32, GOTPCREL and tree Location PC32 relocations
with addend -4 are masked. Placement at the observed addresses
predicts every byte. Object and linked unwind records agree including
CFA, personality and LSDA. Both tree Location payloads and their source
paths agree. Each byte is mutated separately and truncation is rejected.
The three other matches in the [Info API scan](../RE-012-info-builder-keys-115/)
have different tree and reserve targets. All three fail those bindings
despite matching outside fields. No credit for them here.

Keeping the default iterator size hint gives a 607-byte vector builder.
Sixteen codegen units give a 425-byte set builder. Both retain the same
304-byte unrelocated caller. Its bytes alone cannot identify its helpers.

## Reproduce

Run at repository root, Linux x86-64, rustc 1.95.0, LLVM 22.1.2,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Use fresh directories.
The capture used --record on the first run.

```sh
set -eu
p=research/work-items/RE-008-i3926-stake-members-595c270
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    d=work/stake-members-595c270-$n
    bash "$p/build.sh" "$d"
    python3 -B "$p/census.py" "$d" >"$d/replay.log"
    cmp "$p/offline.log" "$d/replay.log"
done
objdump -d -Mintel --start-address=0x595c270 --stop-address=0x595c3a0 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5b874a0 --stop-address=0x5b877d0 artifacts/node/115/hl-node
```

## Limits

Names and source layout are inferred. The upstream stakes method is a
stand-in. The link permits unresolved allocator imports. Sorting, bulk
loading, reserve, external helpers, other state-machine arms, original
compiler options and whole-ELF placement remain outside this comparison.
No gate change. Next, compare the weight test in 0x595bc40 against the
same stake-map layout.
