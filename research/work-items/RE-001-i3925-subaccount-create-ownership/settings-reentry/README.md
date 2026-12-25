# RE-010 #3925 · Repeated child settings updates after relocation

Vaults, Linux x86-64 hl-node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference and source base ecca19350d18c69b52dedc81edbd4c780d62c984. MIT.

## Reproduce

From repository root with Python 3.12.3, binutils 2.42 and rustc 1.95.0.
Only independent Rust std programs run natively.

```sh
q=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-reentry
(cd "$q" && sha256sum -c MANIFEST.sha256)
bash "$q/run.sh" | cmp - "$q/offline.log"
```

## Evidence

[Dual growth](../settings-dual-growth/) ended at first installation.
[Replay](reenter.py) retains its memory for six more comparisons after each
of 20 insertions. [Log](offline.log) lists ELF VA FDEs, six 120-byte actor
inputs in order, old bucket count, retry bit, in-place bit, write decisions
and focused bytes. Reader 0x3c18260 calls 0x4716f00 at 0x3c182c4. We supply
the actual returned buffer at rsp+0x90 to the comparison at 0x285cc57.
This is a synthetic handoff. No continuous control flow across requests
is claimed. Memory primitives, allocator outcomes and hash values are supplied.

## Implementation and comparison

Two optimized builds apiece of [index.rs](../settings-index-growth/index.rs)
and [write.rs](../settings-write/write.rs) agree. Compare all live 256-byte
rows, 72 descriptor bytes and complete new index after every comparison.
Check reader fields except inactive doubles, plus untouched output padding.
The first read has different padding from the actor. After disabling the tag,
changing only inactive doubles preserves the physical row. Re-enabling with
zero doubles replaces those bytes. Restoring original doubles writes once.
Every hit via 0x285cfab returns the installed row even when retry filled
capacity exactly. No further allocator calls or reserve entries occurred.

## Results and limitations

Sequences=20 comparisons=120 writes=60 skips=60 rejected_mutations=2.
Redirecting the final reader load or the child tag comparison to adjacent
fields broke readback or decision respectively. No compiled comparison,
masks, registry or gate request. Next trace the actual upstream child
read into the handler under a populated settings map.
