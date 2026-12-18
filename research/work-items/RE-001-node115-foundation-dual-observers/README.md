# RE-001 #3906 | Which two last-reference paths do both launchers share?

Foundation, Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference main c7571fdad16640f50c6e88390b66b28d0e509279 plus the sibling
subscriber-drops sender model. Two rust-alloc dependency windows, no gate
request. Only static reads and offline compilation were used.

## Reproduce

Run from the repository root on Linux x86-64 with rustc and Cargo 1.95.0,
Capstone 5.0.7, pyelftools 0.33 and the vendored dependency prerequisites.

```sh
d=research/work-items/RE-001-node115-foundation-dual-observers
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/check.py" >work/dual-observers.log
cmp "$d/offline.log" work/dual-observers.log
objdump -d -Mintel --start-address=0x5a8c530 --stop-address=0x5a8c863 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a8ca60 --stop-address=0x5a8cdaf artifacts/node/115/hl-node
make verify catalogue-check
```

Initial registration uses `python3 "$d/check.py" --register` and
`make catalogue`. [build.sh](build.sh) gives the full options, including two
codegen units for main, ThinLTO and cold callsite threshold 75. The locked
node115-base and RE-008 sender builds supply dependencies. Both probe builds
recompile main and both support crates, sharing Cargo outputs. No executable
is run. The original project graph and compiler flags are unknown.

## Evidence

All addresses are ELF VAs. The [out_recver capture](../RE-001-node115-foundation-launch-drops/)
drop at 0x5a4e800 releases the pointer at +0xb0 via 0x64e72c0 and +0xc0
via 0x64e6f20 after a last strong decrement. The [node_ip_updater drop](../RE-001-node115-foundation-ip-drop/)
at 0x5a3be70 uses both slots too. [offline.log](offline.log) records all
11 call instructions across those two FDEs and the RELATIVE resolutions.

| Slot | Complete .text interval | FDE | LSDA | Raw equal | Outside fields |
|---|---|---|---|---|---|
| 0x64e72c0 | [0x5a8c530, 0x5a8c863) | 0x13aae90 | 0x3eb040 | 744/819 | 719/719 |
| 0x64e6f20 | [0x5a8ca60, 0x5a8cdaf) | 0x13aaf9c | 0x3eb0dc | 770/847 | 751/751 |

Both load the allocation through the first argument and distinguish the
high-bit-only capacity at allocation +0x6c0. The first calls 0x5251260
for the tree or 0x57d8c40 on both runs of the wrapped 40-byte rows.
The second frees a 24-byte-stride ring or loops through 0x51ded00. Both
drain a tree at +0x6e0 via 0x51dc470. Only the second repeats that loop at
+0x6f8 and calls 0x5247710 on +0x710. Last weak release frees 0x700 and
0x730 bytes respectively.

Both also free the buffer at +0x20/+0x28, call 0x15516f0 on +0x140 and
0x5a39fb0 twice at +0x168 and +0x410. The value 1,000,000,000 at +0x138
skips the hash allocation and +0x40 writer drop. The other path computes
49 times the bucket mask plus 65 for a nonempty allocation. Cleanup can
instead call 0x5a5b1e0 with +0x38.

## Interpretation and controls

[main.rs](main.rs) combines the repository L1Map, Tokio sender, lock
registration and two observer tails with a 264-byte optional record. Its
Duration supplies the invalid nanosecond niche. Its 176-byte DailyLiner
fits immediately before the 48-byte-bucket map. The observer model adapts
lock-observers and the optional record builds on the A97 finding in
foundation-drop-layouts. Rust field ordering and the explicit size checks
make this a layout witness. The field names, key types, contents of the
plain words and actual lock implementation remain inferred.

The typed Arc drop shims select distinct compiled functions. The sibling
lock-finalizers comparator verifies both linked copies, full FDE lengths,
CFI, LSDA, every source .rela.text field and the direct or GOT destinations.
[windows.json](windows.json) lists 25 and 24 four-byte PLT32/GOTPCREL
fields, including section-relative addends. [bodies.bin](bodies.bin)
retains the unmodified linked bodies. Both qualify only after relocation,
zero raw-identical or unmatched among these two. Every one-byte low-bit
flip, truncation and extension fails. Adding one word after the writer keeps
both lengths but changes 27 and 29 unmasked bytes, respectively.

The helper diagnostics give no additional credit. Even at equal extent
the lock differs at +409 decimal, and both dying_next instances and
0x5247710 differ. The sender iterator, slice, observer, writer and allocator
differ in length in this build. Agreement outside helper fields alone leaves
their downstream references open. Vtables, other data, CIE/personality,
link layout, behavior and whole-ELF identity remain open. Next reconstruct
the surrounding capture drop at 0x5a4e800, including its constant writes.
