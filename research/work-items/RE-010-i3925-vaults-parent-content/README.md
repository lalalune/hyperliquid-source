# RE-010 #3925 | Parent readers over buffered Content

Vaults, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 83107a56f1 and the lane's RE-010-i3925-vaults-visitors comparator.
This tests whether external evidence predicts all displacements in the three
existing fp-vaults windows for the VaultRelationship::Parent Content reader.
The independent Rust derive in RE-008-alt-oracle-hip3-template,
harness/l/src/trackers.rs lines 238–247, uses type/data tagging and a
childAddresses BTreeSet. The original census and candidates are preserved.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. No captured or harness binary execution.
The original locked release profile uses opt-level 3, overflow checks and
ThinLTO. The saved run reused both builds from the visitors packet.

```sh
set -e
base=research/work-items/RE-008-alt-oracle-hip3-template
d=research/work-items/RE-010-i3925-vaults-parent-content
for p in "$base" "$d"; do (cd "$p" && sha256sum -c MANIFEST.sha256); done
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for i in 1 2; do
    export CARGO_TARGET_DIR=$PWD/work/v11/b$i
    (cd "$base/harness" && cargo +1.95.0 build -j 4 --release --offline --locked)
done
python3 "$d/check.py" work/v11/b1 work/v11/b2
```

Use separate fresh build directories and a single checkout. The executable
hash in offline.log can depend on checkout path. The check requires identical
builds, STT_FUNC and FDE lengths, object bytes and relocation metadata.
Initial generation used --write. Registry replay uses --register followed
by make catalogue. records.json keys each role by its first RELA ordinal.

## Observations

| Complete ELF VA range, end excluded | Map caller | Before | After | Jump tables base | Field vtable |
| --- | --- | ---: | ---: | --- | --- |
| 0x1fc9c30..0x1fca8a1 | 0x2862730 | 2962 | 3185 | 0x5d9f5c | 0x6429fe8 |
| 0x39586c0..0x3959331 | 0x4444750 | 2957 | 3185 | 0x7a3f04 | 0x6472098 |
| 0x568dad0..0x568e741 | 0x4d623a0 | 2949 | 3185 | 0x92cbdc | 0x64af110 |

One post-ThinLTO body has exactly these three hits among equal-length .text
FDEs when skipping the four bytes of each PC32, PLT32 and GOTPCREL slot.
The before count includes incidental zero bytes. All three bodies are erased
together before prediction. Placing S + A - P at 66 slots per copy, 43
distinct symbols, takes 8868 of 9555 bytes to 9555 with zero masks.
Each placed image matches exactly one FDE. Both jump tables use the same
section symbol. Slot 7 has addend +84, pointing 88 bytes beyond the first
table. The 22 and 15 signed relative entries reproduce every local label.
The 149-byte LSDAs match, including two-byte ULEBs for the type offset
and call-site length. Moving the CIE pointer, function start, LSDA reference
and indirect personality reference reproduces all frame bytes. The map
caller's CIE supplies slot 0x64efa28, RELATIVE to the independently
registered raw-equal rust_eh_personality at 0x5cad7b0.

## Selection and limits

The Parent expectation identifies three vtables by their 25-byte methods.
For each region it selects the visitor helpers among up to 884 masked hits.
Three 116-byte sequence helpers survive per region. The separate 4972-byte
MessagePack reader calls two, leaving 0x2854b90, 0x4418a90 and 0x4d4db00.
Two 2899-byte siblings at 0x1fe6bc0 and 0x3965b80 share the first two
field vtables. Of 1560 tables naming field identifier, exactly one has
no remaining RIP-relative 64-bit LEA in .text after erasure. This scan
recognizes encodings, including possible unaligned hits. It does not prove
all xrefs. The last table follows by elimination under the single-use
hypothesis. Region order and the childAddresses literal nearest the map
panic string are layout inferences developed after target inspection.

The 139-byte tree drop selects a single 938-byte dying_next call per
region. None of those iterators matches this build under its relocation
mask. The same drop, iterator, invalid type and length helpers identify
two masked 1225-byte tree readers and an 866-byte third reader at 0x5692a20.
The third has only call-edge support here. Helper closure remains open.
Wrong-region placement, shifted and short reads, a flipped first byte,
each wrong destination and every label perturbation fail comparison.
No data, unwind or helper bytes enter the totals. These are upgrades to
three disjoint existing comparisons. No new physical coverage or gate.
Next determine which build reproduces the third tree reader.
