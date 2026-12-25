# RE-010 #3925 · Reverse ownership after index growth

Vaults, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base bbc9eb02e27a6da9705ef2a2473fcd49d64ae610. MIT. Static only.

## Reproduce

From repository root with Python 3.12.3, GNU binutils 2.42 and rustc
1.95.0 (59807616e). Standalone std Rust, no Cargo dependencies.

```sh
set -eo pipefail
p=research/work-items/RE-001-i3925-subaccount-create-ownership
d=$p/reverse-growth
for item in reverse-insert reverse-readback reverse-growth; do
 (cd "$p/$item" && sha256sum -c MANIFEST.sha256)
done
tmp=$(mktemp -d)
for i in 1 2; do rustc --edition=2021 -O "$d/grow.rs" -o "$tmp/grow$i"; done
cmp "$tmp/grow1" "$tmp/grow2"
python3 -B "$d/growth.py" "$tmp/grow1" | cmp - "$d/offline.log"
bash "$d/dump.sh" | cmp - "$d/raw.txt"
```

## Evidence and comparison

Previously reverse-insert supplied spare index capacity. Here the same
creation site reaches 0x3eceb96 with zero remaining inserts. The ELF
relative relocation at 0x64e62c0 points to [0x3ee2c20,0x3ee33c1)
(FDE digest in offline.log, complete disassembly in raw.txt). The caller
passes map+24, 1, row base, length, 1. Above half capacity at 0x3ee2c73
the allocation path replaces the index. It scans occupied lanes in
ascending physical order (0x3ee30ce..0x3ee314b), bounds checks each
reverse index, then reads the stored hash at row base + 48 * index.
It writes high seven bits and mirror at 0x3ee31ba..0x3ee31be and
copies the original index at 0x3ee31ec. Header replacement precedes
the old descriptor handoff at 0x3ee326d. The caller resumes probing
at 0x3ece870. The 64-bucket case changes collision order to start
with rows 50..55, despite preserving row order in memory.

grow.rs independently computes final index bytes for these full inputs.
The interpreter compares all allocation bytes including untouched 0xa5
slots without masks, plus the descriptor and rows. Each normal log line
gives old/new size, exit VA, allocation SHA-256 and physical scan order
with appended index. The paired reader lines use the sibling format.
Hash 0x4717440 is fixed, allocation 0x6355830 supplies synthetic space,
memset is modeled and 0x3ddd030 checks the outgoing descriptor only.
No captured execution or compiled target match claimed.

## Results and limits

11/11 allocations match (empty sentinel then 4,8,16,32,64 buckets
with colliding and mixed stored hashes). 118/118 paired membership
and master probes pass on colliding nonempty inputs including five
misses. Singleton output bypasses probing and is excluded. Five
invalid first indices reach 0x3ee332d before header replacement.
Mutating row stride or fingerprint shift fails the index comparison.
No registration or gate. Real hashing, allocation failures, in-place
rehash, row growth and rollback remain open. Next follow row reserve
at 0x3ecea7b when both capacities run out.
