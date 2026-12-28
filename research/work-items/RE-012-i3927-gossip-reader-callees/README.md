# RE-012 #3927 · Which helper instances do the gossip tasks use?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `06c1fb2ac946d8b0bd1ce36119ba3d8274eb4d93`. Addresses are ELF VAs.

The [request task](../RE-009-i3910-storage-dec25-gossip-rpc/) at 0x5a60a50,
its handler drop at 0x5a5ae00 and the [NV reader](../RE-009-i3910-storage-dec25-nv-reader/)
at 0x5a806f0 now reproduce **six more of their own helper bodies** in two
locked Rust builds. This is a comparison within each link. The six bodies
already have separate registry records. No registry or acceptance change.

| Graph and destination | Role | Earlier bytes | Now and #115 | Linked bytes equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: | ---: |
| RPC 0x5a4fa00 | Reply drop | 165 | 288 | 271 | 268/268 |
| RPC 0x5a50650 | Stream drop | 737 | 184 | 138 | 120/120 |
| RPC 0x5a59590 | Pending write drop | 155 | 160 | 141 | 132/132 |
| RPC 0x5aaa0c0 | Client block error Display | 60 | 394 | 344 | 338/338 |
| RPC 0x5ab6ce0 | Timed write poll | 4,070 | 267 | 234 | 223/223 |
| NV 0x5a8e5b0 | Channel allocation release | 432 | 416 | 383 | 372/372 |

Their complete unwind comparisons agree. Of 90 directly referenced
probe and target pairs, equality outside compiler fields rises from
66 to 72. Three of the 72 still have unwind padding differences. The
three parents retain all 9,359 original unplaced bytes, all 274
relocation records and their equal unwind verdicts. Their earlier
target-assisted placements are outside this comparison.

## Recovering the actual call destinations

The original summaries shorten compiler names, try each surviving
instantiation and skip names absent from that lookup. At displacement
offsets 2454 and 3201 in the RPC poll the two record writers have the
same shortened name and length (641 bytes). The second is numbered
`#1` by the original extractor. It is absent from the summary. Its call
actually reaches a different compiler function, corresponding to the
653-byte 0x4e3db10. The first corresponds to the 634-byte 0x4e3fb80.
Both are stubs. There are consequently 24 original differences here,
one more than the combined logs report.

[links.py](links.py) follows each displacement and, for a GOT load, the
dynamic slot. It requires the linked destination to agree with the
specific retained relocation, symbol and addend. It checks the symbol
extent against its unwind entry. The [direct comparison](direct.tsv)
covers 163 references to functions compiled in the two probes.
Repeated sites share a row within one probe. Decimal offsets identify
the relocated four-byte fields in the parent. The 28 additional
allocator references are unresolved in these headers-only builds.
The other 83 references include data, TLS and imports.

For equal lengths, raw counts use the linked probe as-is. Fixed counts
omit only the four bytes of each emitted text relocation. No target
field is installed. Different lengths have no byte score. The
[nested comparison](nested.tsv) follows another 58 references from
12 selected functions with equal fixed bytes. A function may occur
in both tables. Counts across the tables are never added together.

## What changed in the Rust probes

[build.py](build.py) stages copies. It uses the [existing reply layout](../RE-012-node115-runtime-high-rpc-reply/model/src/lib.rs)
for the paired owners, body, rows and small or tree peer map.
A consuming peer iterator and a second writer keep the shared paths
available. Five codegen units in the RPC node crate preserve both
parents. One unit gave a 5,066-byte task in the earlier sweep.
With the original layout the handler drop already matched even
though the three drops that it called did not.

[error.rs](error.rs) uses all seven [production messages](../../../src/net-utils/src/gossip.rs)
with a separate round printer. At 0x5aaa0c0 the three formatted arms
use 0x53d57b0, a 54-byte adapter which re-enters formatting with the
266-byte unsigned printer at 0x1689420. A plain integer version also
matched the outer 394 bytes outside fields but called a 249-byte
printer instead of the adapter. The seven case destinations, four
plain strings and four format streams including terminators are
checked against the node. The local Rust tests cover every message,
zero, the maximum round, and a rejecting output sink.

In the reader, the two-word event now owns either bytes or a block
with optional rows. 0x5a81590 and 0x5a8e5b0 both reach the same
142-byte event destructor at 0x5a52890. The 160-, 155- and 57-byte
Arc releases agree in this graph. Their callers show why the
candidate must distinguish the two meanings of the second pointer.

## What remains open

Eight of the 18 remaining direct differences involve stand-ins for codecs, logging and the synchronous reply. The
[separate reply model](../RE-012-i3927-rpc-reply/) exercises that
decision boundary. Its code remains separate here. The other ten are
real differences in library or stream code. In particular both
readers give 6,091 bytes against 6,077. Trying one integer type for
both lengths changed the reader or even its caller without closing
the gap. The stream drop agrees only in the RPC build.

Six nested comparisons differ. For example, the block owner release
at 0x5a8d7c0 has 233 bytes in the RPC graph and 160 in the reader.
Only the reader version agrees. The underlying types, compiler
partition, full link and inner behavior remain unproved.

## Reproduction

Use Linux x86-64, Rust 1.95.0 and Python 3.12 from repository root.
Supply the pinned ELF at `artifacts/node/115/hl-node`. Four locked
offline builds use local paths and independent Cargo homes. The
node and the linked probes are read as data. Only the independently
compiled formatter tests run.

```sh
p=research/work-items/RE-012-i3927-gossip-reader-callees
bash "$p/replay.sh"
```

The script requires user, mount and network namespaces. It mounts a
private tmpfs on /tmp and binds this checkout read-only at /tmp/node115.
Both disappear on exit. Absolute directories affected some linked
displacements in early builds. Remapping path strings alone still
left raw-count drift. Two different outer paths with this layout
gave identical tables, including the raw counts. The verifier
compares both files byte for byte as a pair. The table above reports
the first build layout.

## Evidence

Change types: non-ui

Proof of change: The #3927 comparison of six gossip helpers
stopped at `different direct.tsv` on this x86-64 host, including with
Python 3.12. The private directory layout alone did not reproduce the
raw counts. [Direct](gcc16-direct.tsv) and [nested](gcc16-nested.tsv)
preserve the second result alongside the original files. Raw counts differ in 30 direct
cells and one nested cell. Lengths, sites, fixed scores and
unwind classifications are identical. The root cause of the link difference
has not been isolated.

In the six helpers, stream drop 0x5a50650 has 139 raw equal bytes here
and timed write 0x5ab6ce0 has 235. Both gained one. The total is
1,513/1,709 raw with 1,453/1,453 fixed in both builds. All 64 relocation
fields remain in the raw comparison. The only excluded positions for
the fixed comparison are still the compiler fields described above.

Test results: The same replay command checks either exact pair. Two
mixed pairs, six changes to raw, fixed and unwind cells and two
truncated tables were rejected. No gate or new registration follows.

Runtime logs: [Second build, initial failure and controls](gcc16.log).

[Results](offline.log) include both source controls, exchanged compiler
references, all 1,453 single-byte changes outside the fields of the
six functions, seven case permutations and 199 text changes.
