# RE-012 #3911 | Which recorder is shared by both frame readers and writers?

Transport, Linux x86-64 #115
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 5846d1363efb641fab664d4fbbfcae4965744efe. ELF VAs.

## Evidence

- Change types: non-ui
- Proof of change: [Results](results.json) resolve the [837-byte negative](../records.json) at 0x47855c0. Both reads and both writes call through 0x64e7798. The RPC read at 0x5ab594e adds the fourth edge to the earlier timing trace.
- Test results: Two identical compiler objects, 50 individual relocation shifts and 1945 one-bit corruptions rejected per build. Only one sampler and one key hash hit among equal-length FDEs. Sixteen identical writers exist. Both hash calls select 0x4767140.
- Runtime logs: [Offline replay](offline.log). Static only. No node or network.

## Reproduce

Use the two locked release builds in [getter placement](../../RE-012-node115-registry-keys/getter-placement/README.md#reproduce).
Run from root with Python 3.12, GNU readelf and rustc 1.95.0.

```bash
p=research/work-items/RE-012-node115-lz4-timing/sampler-placement
python3 -B "$p/replay.py" work/g3911a work/g3911b >"$p/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Implementation and comparison

[Independent Rust](sample.rs) charges raw, encoded and block totals before
draw(50). A miss in the selected direction/port table constructs a 608-byte
observer from a borrowed name and port threshold. Secondary 0.5 and weighting
are set before insertion. The update receives count one while locked.
Relaxed ordering is a projection. The machine code alone cannot distinguish
stronger orderings here. The tuple fixes comparison order. Retaining the
reference hash ABI and disabling LLVM nounwind inference keeps the port
address calculation after the hash call. Default -O alone in this probe
also produced 1098 bytes but moved that calculation before the call.

Replay writes only ELF S+A-P fields at zero compiler slots, without masks.
It checks literals, slot destinations, target source coordinates and
the once table. The observer internals are opaque. Draw, construction and
update use external Rust signatures. Source coordinates differ and are
bound to the target descriptors. This proves neither the original build
flags nor LSDA, allocator, mutex, random stream, observer or global data
identity. Growth still measures 2952 against 2811. No milestone claim.

Controller offsets in [placed.hex](placed.hex) are decoded bytes.
Replace node115-fp-tcp-timing-47855c0 at offset 0 (914 raw, 1098 placed).
Upgrade the existing 0x4767440 key hash at 1098 (360 raw, 376 placed).
The 471-byte writer at 1474 is supporting evidence only. Next exercise
the sampled observer boundary from owned receive completion.
