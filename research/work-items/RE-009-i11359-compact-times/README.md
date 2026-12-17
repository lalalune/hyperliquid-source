# RE-009 · #11359 · Decode the two remaining compact Exchange clocks

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The compact report now exposes 21 of 59 slots. Positions 16 and 45
are `post_only_until_time` and `lvt`. The previous 19-slot source and
test files in [before](before/) match all three SHA-256 values from the
[guard evidence](../RE-009-i11359-compact-bucket-guards/offline.log).
The optional `--before` run rebuilds those files in a disposable copy.
The archived version also passed all seven checks immediately before
the live change. The earlier 13-slot snapshots are untouched.

The [static clock check](../RE-009-node115-rmp-exchange-times/verify.py)
binds ELF VAs 0x5481032 and 0x5481460 to compact offsets +0x4294 and
+0x42a0. The twelve-byte fields share the descriptor at 0x64a8368
with slot 15. Its method 0x3d5e950 reaches 0x141b1e0 via 0x64df5a0.
The first word packs a signed year and ordinal, ignoring the low nibble.
The second word is unsigned seconds. The third word is copied unchanged.

[The new reader](../../../src/hl-node/src/checkpoint_root/clocks.rs)
uses the existing ABCI `PackedDateTime::leaf_bytes` for this visitor.
The leaf preimage is signed little-endian Unix seconds followed by
four fraction bytes. Tests check the second before the Unix epoch,
the epoch itself and leap day 2000. An independent implementation
at slot 15 checks 45 combinations of extreme signed years and
ordinal fields. Raw boundary words exercise the visitor only. Calendar
producer validity and the two values after block execution remain open.

## Replay offline

Run at the repository root. The [selected output](offline.log) records the
tested parent, Rust input hashes, validator result and focused tests.

```sh
p=research/work-items/RE-009-i11359-compact-times
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/replay.py" --before
```

These are static checks and synthetic materialized images. Local engine
state still supplies no #115 captures. No digest is returned for an
incomplete report, and no live replay or acceptance gate is claimed.
