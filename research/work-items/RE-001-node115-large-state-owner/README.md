# RE-001 #3929 · The 0x42c8-byte ABCI restore owner

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VAs, exclusive ends. Reference 994067d175 and the
[Locus drops](../RE-001-node115-locus-drops/). ABCI allocation,
rust-core dependency. Static analysis only. No gate requested.

## Evidence

The [restore box destructor](../RE-009-node115-abci-restore-drop-helpers/)
at 0x3d13b10 calls 0x3d14c80 at 0x3d13b17. Its normal and unwind
paths both load 0x42c8 for deallocation. Relative slot 0x64e73a0
points to 0x3c13610. That caller requests 0x42c8 bytes, copies the
same count and calls 0x3d14c80 at 0x3c136ca on cleanup. These two
selected caller bodies are in [census.json](census.json).
The first call in the callee targets Locus drop 0x3d13b50.

The previously compared [smaller owner](../RE-002-node115-perpdex-owner-drop/)
at 0x3cf1010 and FDE 0x3d14c80..0x3d15aab have the same length
and the same 95 operand positions. At +0x19 the former uses the
displacement 0x1fa8, the latter 0x3ac8. The 0x1b20 difference
equals the size difference of the two layouts. The two direct call
operands at +0x478 and +0xd52 change from 0x3d13650 to 0x3d0c700.
The other 93 decoded referents agree. The 1035-byte helper at
0x3d0c700 remains to be reconstructed in this chain.

## Implementation and comparison

[build.sh](build.sh) reuses the repository's MIT probe and changes
the exported instantiation from Outer<F13g, Gs> to Outer<F13, Gs>.
This combines the large payload with the second set of map types.
The declaration order, niche classes and opaque leaves come from
that probe. The build invokes no captured or compiled executable.
The unresolved sink is tolerated only for producing ThinLTO objects.
No linked binary or operational state implementation is claimed.

Two Rust 1.95.0 builds at opt-level 3, checked overflow, v0 names
and 16 CGUs give the same [3627-byte STT_FUNC](bodies.bin).
3258 raw bytes agree and 3247/3247 fixed bytes agree. This is the
only fixed match among 11 equal-length FDEs. The 0x27a8-byte layout
gives 3013/3247. Only four-byte PLT32 and GOTPCREL RELAs with addend
-4 are masked. The replay checks allocator and cleanup slots and
the resume PLT. It compares prior symbol names without ThinLTO
suffixes and checks type fragments at 14 unnamed local relocations.
One-bit operand mutations preserve masking and change the decoded
destination. A mutated opcode and a shortened frame fail. Unwind
comparison permits trailing zero CFA padding and symbolic personality
versus 0x5cad7b0.

[offline.log](offline.log) records 45 distinct direct helper starts.
35 operands reach 19 stand-ins. Of the remaining helpers, 16 match
outside object relocations, six differ there and four differ in
extent. These supporting checks give no extra credit. Helper bindings,
indirect dispatch, placement, transitive exception paths and final
ELF identity remain open. Next test 0x3d0c700 against the large
payload drop reached by the other boxed instances.

## Inventory and replay

One additional physical dependency window, zero raw-equal, one
relocation-qualified. [inventory.py](inventory.py) finds one direct
edge from retained ABCI member 0x3d13b10. The frozen eight-component
proposal still has 10040 starts, 9795 aligned and 245 outside.
External unregistered targets fall from 982 to 981.

Bash from repository root, Linux x86-64, Python 3.12, Capstone
5.0.7 and pyelftools 0.33. Keep out/edges.jsonl from the map review.

```bash
set -euo pipefail
p=research/work-items/RE-001-node115-large-state-owner
for i in a b; do
    bash "$p/build.sh" "$w/owner-$i"
    python3 -B "$p/check.py" "$w/owner-$i" | diff -u "$p/offline.log" -
done
python3 -B "$p/inventory.py" "$w/out/edges.jsonl" | diff -u "$p/inventory.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/register.py"
python3 -B tools/byte_window_overlaps.py
make verify reproduce catalogue-check
```

Initial export appends --write to check.py and --register to
register.py before make catalogue. The row goes to dep-rust-core-02.
