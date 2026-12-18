# RE-011 #3918 · Mempool, block context and transaction cleanup

Linux x86-64 hl-node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `df6e015a40`. Static comparison only. No gate changes.

## Evidence

Each range below is one complete half-open FDE. The candidate is one full
post-ThinLTO STT_FUNC. All four occur in the same build, repeated from
clean directories. Only the readers count toward EVM. The transaction drop counts toward
rust-core. During verification 7537746595 registered 0x393f740 as
node115-core-vector-drain-393f740. It remains a cross-check here and
receives no new credit. The three new ranges have 2,050/2,340 raw bytes
equal and 2,040/2,040 outside 75 fields.

| Role | Range | Direct call sites | Raw | Outside relocations |
|---|---|---|---:|---:|
| Mempool byte sequence | 0x2f8e690..0x2f8e915 | 0x32a51e1 | 572/645 | 569/569 |
| BuildBlockContext byte sequence | 0x2fae280..0x2fae633 | 0x315ec19 | 850/947 | 847/847 |
| BTreeMap consuming iterator drop | 0x393f740..0x393f862 | 0x2f8e8b1, 0x2fae55f | 252/290 | 250/250 |
| Signed transaction drop | 0x3d85960..0x3d85c4c | 0x393f7d0, 0x393f81f, 0x458f0e0, 0x458f1b0, 0x458f1ff | 628/748 | 624/624 |

The readers reference the names and field counts via 0x6462850 and
0x64642e0. Both call 0x2f7fe90 to construct length errors. The Mempool
reader calls 0x35ff360 for a map, and the context reader calls 0x4210c50,
0x469b910 and 0x3803550 for the mempool, bucket guard and optional block.
On a later error both readers handle the ring via 0x458eff0 or build
tree iterator state inline and call 0x393f740. In the context reader
this construction begins at 0x2fae4e8. Its success path copies 0x350
bytes at 0x2fae57a. This closes the second BuildBlockContext reader left
open in RE-011-node115-evm-seq-visitors.

At 0x393f7af the tree cleanup adds 16 to the vector's data pointer
before advancing by 0x160 per element. The ring cleanup also strides
0x160. Both call 0x3d85960. This supports the earlier observation in
RE-001-node115-foundation-json-mempool-rows. The drop reads a word at
offset zero, branches above 3 to 0x3d85af1 and otherwise dispatches
through 0x7bda20. All four signed entries resolve to the compiled local
offsets (0x3d85989, 0x3d85a6b, 0x3d859b3, 0x3d85a4b). The repeated
Once panic references agree down to the message and futex.rs location.

## Model and controls

The existing locked RE-011-alt-evm-decoders harness already describes
the two records. Instantiating its by-value tree walk on mempool entries
causes the compiler to retain the consuming iterator cleanup separately.
With the original tuple this reproduced both readers, but the 290-byte
iterator differed outside relocations at offsets 112 through 117. The
candidate omitted the pointer adjustment and had different alignment
padding. A C-layout pair of Time and TransactionSigned models the observed
field offset. Keeping a separate Vec<TransactionSigned> decoder in the
build also preserves the transaction drop instead of folding it into
the pair drop. The pair alone left six differences. These are layout and
code generation hypotheses. The time representation and the harness's
partial transaction and block conversions remain unproved.

`bodies.bin` concatenates the four untouched compiler bodies. `census.json`
records 2,302/2,630 equal raw bytes and 2,290/2,290 outside 85 four-byte
PC32, PLT32 and GOTPCREL fields (addend -4). CFI and LSDA comparisons
pass for all four. The verifier checks caller FDE membership and direct
edges, referenced strings and vtables, local GOT destinations, the memcpy
GLOB_DAT symbol and the _Unwind_Resume PLT jump and JUMP_SLOT symbol.
It compares local helper bodies outside their own relocations. The
candidate for 0x3904b80 differs at equal length 938, and 0x3d93750
is 175 bytes against 182. Both failures are retained in the census.
Other packets already register these addresses. Transitive bindings,
runtime helper equivalence, CIE, final link placement and complete EVM
ownership remain open.

## Replay

Use Linux x86-64, rustc 1.95.0, the cached locked crates and Python 3 with
pyelftools. Run from the repository root. Only the comparison scripts run.

```sh
p=research/work-items/RE-011-evm-context-seq-2fae280
out=$(mktemp -d work/context-seq.XXXXXXXX)
for pass in a b; do
    bash "$p/build.sh" "$out/$pass"
    python3 -B "$p/census.py" "$out/$pass/target/release/deps"
    python3 -B "$p/negative.py" "$out/$pass/target/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial capture added `--write` to census.py. Registration used
`python3 -B "$p/register.py"` followed by `make catalogue` after staging.
See `offline.log` for both replays. Each rejects truncation, shifted
starts, opcode corruption and each omitted mask, plus 145 individual
mutations of target bytes, call displacements, constant data, helper
entries, PLT and jump table entries in memory.
