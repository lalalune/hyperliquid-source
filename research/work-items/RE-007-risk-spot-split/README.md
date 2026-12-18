# RE-007 #3916 · Signed spot key splits 0x3ceb880 and 0x3cebeb0

Linux x86-64 node #115, artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 5f7d912e51. What happens inside the two opaque map builders
in RE-007-node115-risk-spot-keyed-refresh and RE-007-node115-part-risk-29-proof?
Risk, one shared code shape, two complete extent mismatches. No gate change.

## Observations

Image VAs, exclusive ends. Each call passes stack output, a mutable map
address and the address of a spilled 32-bit argument. The caller context
in the packets above drops the residual map and installs the output.

| Caller FDE start | Call | Target FDE | Collect | Cleanup |
|---|---|---|---|---|
| 0x3bfa110 | 0x3bfa13e | [0x3ceb880,0x3cebea4) | 0x3dd4200 | 0x3cefdb0 |
| 0x3674a40 | 0x3674a60 | [0x3cebeb0,0x3cec4d4) | 0x3db76c0 | 0x3ceff80 |

The first input points at +0x4d0. The second comes from the per-user
replacement. The targets differ at 40 bytes, all inside the 19 observed
four-byte external operands. Only the collect and cleanup destinations
differ. records.json preserves both sets of operands and branch edges.
Offsets below are decimal from either target start.

* The signed-minimum first word selects a tree at +8. Nonempty input
  reaches the split at 0x3536a70 and length calculation at 0x35357f0.
  The first returned length goes to map+24. Comparisons at 350 and
  802 independently skip conversion above 31 rows. Each conversion
  builds a contiguous collection, then drains using 0x390e190.
* The other path uses capacity, pointer, head and length at +0,+8,+16,+24.
  At 234 a signed jge on the first row of the wrapped segment sends
  the search back to the first segment. Otherwise the first segment
  length contributes to the index. Both searches compare 32-bit keys
  using cmovl and setl (274/298 and 530/553), with stride 24.
* The guard at 563 precedes the panic at 0x3cebacc or 0x3cec0fc.
  Suffix storage uses 24 times the remaining length with an allocation
  size check, and copies from the ring through slot 0x64df508.
  The store at 1362 changes input length to the cut index. The result
  has head zero. The normal return copies four words.

## Reconstruction and limits

split.rs models a signed i32 lower bound. The input keeps keys strictly
below the bound. The output includes equality, so the replacement in
both caller contexts retains the suffix. Each tree half below 32 entries
becomes a ring. This mutating split is a correction to the immutable
builder placeholder in the earlier probe. The two 16-byte value types
only model row geometry. The key's domain, value meaning, comparator
aliases and other callers remain unresolved.

Two independent ThinLTO builds emit 1,631 bytes per symbol, identical
text with distinct relocation symbols. bodies.bin stores the text once.
All 19 target operands pair by operation and inferred role with compiler
relocations. The compiler emits one additional sdallocx reference at
660 for the old ring case. It also places ring allocation before the
second conversion. The target uses two unsigned comparisons against
31. The second compiled test uses >=32. CFA programs differ and there
are nine object LSDA entries against eight target entries. A direct
VecDeque collect variant gave 1,578 bytes but passed a four-word
collection result where target code reads a Vec triple. Collecting to
Vec before conversion models that triple. No aligned metric, mask or
matched bytes are claimed.

The 313-byte length helper matches raw. The 938-byte drain agrees
outside eight RELA fields. Neither is registered here. The tree split
itself is 2,827/2,763 versus 2,200 bytes, the collections are 657/609
versus 625, and the 171-byte cleanup differs at 121 non-relocation
bytes. GOT targets, panic locations beyond observed references,
callee equivalence and whole-component identity remain open.

## Reproduction

Linux x86-64, Capstone 5.0.7, pyelftools, pinned allocator graph and
RE-007-risk-margin-bin/check.py. Run from repository root.

    p=research/work-items/RE-007-risk-spot-split
    for i in a b; do
        cargo +1.95.0 build --manifest-path src/node115-risk-question-rmp/Cargo.toml --release --locked --offline -j5 --target-dir work/ob-deps-$i
    done
    objdump -d -Mintel --start-address=0x3ceb880 --stop-address=0x3cec4d4 artifacts/node/115/hl-node
    bash "$p/run.sh" >work/refresh.log
    sed -n '/^node #115/,$p' "$p/offline.log" >work/refresh.expected
    sed -n '/^node #115/,$p' work/refresh.log | diff - work/refresh.expected
    sha256sum -c "$p/MANIFEST.sha256"

Only synthetic tests run. They cover 88 ring splits at different
physical heads and signed boundaries, 36 tree length pairs including
empty, 31 and 32, and caller-style replacement. For each target the
checker rejects mutations to all 19 references and seven decision
instructions plus both one-byte shifts. A mnemonic-only control
originally missed a register change at 274. The replay checks operands.
offline.log includes the object, targets, frames and helper results.
