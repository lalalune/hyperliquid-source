# RE-010 #3925 · Child settings probe agreement

Vaults, Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 483727e0c8d9662a841d78772741a114da68172f. MIT.

## Reproduce

From root with Python 3.12, rustc 1.95.0 and binutils 2.42.
Only the independent std Rust driver runs natively. Two optimized
builds must agree. No Cargo dependencies.

```sh
d=research/work-items/RE-001-i3925-subaccount-create-ownership/settings-probes
(cd "$d" && sha256sum -c MANIFEST.sha256)
bash "$d/run.sh" | cmp - "$d/offline.log"
```

## Evidence

Previously the [reader](../settings-read/README.md) and
[writer](../settings-write/README.md) supplied synthetic map outcomes.
[Replay](check.py) checks ELF VA call edges 0x3c182c4 to 0x4716f00,
0x4716f96 to 0x3ee6280 and 0x285cf5e to 0x26fe590. Full FDE
bounds, hashes, bytes and sample inputs are in [offline.log](offline.log).

The reader returns null on length zero and compares 20 bytes at +232
directly on length one. Otherwise both probes match the top seven bits
in 16 controls, checking every candidate before terminating on ff.
A group with only deleted (80) and occupied lanes continues with
increments 16,32,48 modulo bucket count. Bucket b returns ctrl minus
8b, with the index another eight bytes below. Both probes check this
index against length before reading the key at rows + 256*index + 232.
The reader repeats the bounds check and returns the row base.

## Comparison and limits

[probe.rs](probe.rs) independently predicts row and bucket, ff for
absence and fe for bounds. 619/619 pairs agreed, 195 distinct instruction
addresses visited. Controls cover all 64 starts, a same-tag wrong child,
wrap, multiple groups, every key byte and index equal to length. Bounds
stop at slot 0x64df620 with checked arguments and distinct locations.
Four byte mutations diverged. Transcript SHA-256 covers concatenated
length, start, query, 64 controls, 64 one-byte indices, four rows and
two result bytes per case. The log samples omit deterministic rows.

These synthetic layouts isolate probing, including sparse and deleted
lanes. Hash results are supplied, with fixed tag 53 decimal. No claim
about reachability of every layout, panic internals or hash equivalence.
No compiled comparison or masks. Existing dependency comparisons include
0x4716f00 and 0x3ee6280. No new registration or gate. Next connect
0x26f6360 through the actual creation store to this reader.
