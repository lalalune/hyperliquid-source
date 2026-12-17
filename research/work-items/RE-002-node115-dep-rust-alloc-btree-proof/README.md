# RE-002 #3929 · BTreeSet retention against a two-representation map

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation dependency `rust-alloc`. No gate or registry edits.

## Observations

The Wave 7 vendor census matched three 296-byte BTreeSet::retain
bodies with an unresolved PLT32 at +255. Its simple ordering predicate
does not identify the captured closure. The new [Rust model](model.rs)
reproduces the same source hash for all three and connects that field
to ExtractIfInner::next. The following three next FDEs have no overlap
with byte-coverage.json windows on base 1ea8993f74015a72e62f4db038bac89fd5754044.
Only the next column is proposed for new registration.

| retain caller | next start | end exclusive | next.bin offset | deque search | remove_kv_tracking |
|---|---|---|---:|---|---|
| 0x2317070 | 0x24516c0 | 0x24519b4 | 0 | 0x24c6070 | 0x1d5e9a0 |
| 0x5428d10 | 0x51eacf0 | 0x51eafe4 | 756 | 0x57f7ec0 | 0x4d30700 |
| 0x5428e40 | 0x51ea850 | 0x51eab44 | 1512 | 0x57f7ec0 | 0x4d30700 |

Each 756-byte source section has 745 raw equal bytes, 744/744 equal
outside three four-byte fields and 756/756 equal after placement.
[Source bytes](next.bin) are repeated unlinked compiler output in table order.
GOTPCREL +259 addresses the unique memcmp GLOB_DAT slot 0x64dfb50.
PLT32 +359 and +668 point to the last two columns. All use S - 4 - P
with the slot as S for GOTPCREL. The verifier checks symbol edges in
the objects, decodes actual .eh_frame records at indexed offsets, checks
full linear instruction coverage, local jump boundaries and all calls.
It also reproduces both 455-byte search and both 651-byte removal bodies
after placement. Addresses are static xref observations. The linked
comparison is conditional on those bindings, including the choice between
two equivalent upper copies. It does not predict linker order.

## Interpretation and limits

A 20-byte key advances by 20 in the large-map search, beginning at
node +0x168 with length at +0x246 and edges at +0x248. The deque
search uses 56-byte rows. A successful lookup skips removal. Failure
reaches the tracking helper. This supports set intersection with a
sorted deque or tree, consistent with the L1Map layout. The key and
32-byte value are representatives. Business types, sortedness of
runtime input and original closure source remain unknown.

The verifier checks RE-002-build-provenance and RE-002-node115-vendor-inventory
against the ELF stamp and alloc BTree node.rs path. Neither vendor nor fork
list names alloc. The compiler commit and local rust-std alloc rlib and
metadata hashes are in [offline.txt](offline.txt). The stock Rust sysroot
(MIT OR Apache-2.0) suffices for these windows. No Cargo packages are needed.
This cannot rule out private edits elsewhere or establish original flags.
The downstream remove_leaf_kv section is 1,852 bytes versus 624 at
0x1d4c840 and 0x4d174b0. Its implementation remains unresolved.
No captured code was run.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64 on the base above plus this packet. make doctor and make verify passed on base. Replay below checks six corrupt copies, changing the comparison width or the search displacement independently in each FDE.
- Proof of change: 3 new relocation-qualified candidates totaling 2,268 bytes and three identified caller edges. No credit for already registered neighbors.
- Runtime logs: [offline static replay](offline.txt) includes object fields, raw difference offsets, linked hashes and controls. Use the pinned compiler, Capstone and pyelftools versions shown there.

```sh
p=research/work-items/RE-002-node115-dep-rust-alloc-btree-proof
python3 "$p/verify.py" > work/btree-replay.txt
cmp "$p/offline.txt" work/btree-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
