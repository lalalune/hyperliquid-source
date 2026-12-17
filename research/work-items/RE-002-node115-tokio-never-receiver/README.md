# RE-002 #3929 · MPSC Never receiver

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [channel comparison](../RE-002-node115-tokio-channel-pairs/records.json) withheld the
90-byte FDE at `0x16f49a0` because both earlier 709-byte Drop candidates failed the 712-byte
callee boundary. That comparison and the retired `node115-fde-comptwin-16f49a0` stay unchanged.

The [HTTP response probe](../RE-002-node115-tokio-http-pairs/) contains a separate
compiler section for `futures_channel::mpsc::Receiver<hyper::common::never::Never>`.
The normal and wide links reproduce the 709-byte mismatch. The cold link reaches
a 712-byte Drop at +8, a 275-byte Arc cleanup through the same slot at +38 and +72,
the imported unwind function at +80 and a panic cleanup through the slot at +86.
Its map identifies each compiler section and each RELA field names the same symbol
as its local destination. The checker validates the panic message and compares every
direct helper against its complete node FDE.

The Drop compiler bytes match the entire unlinked 712-byte
[earlier census section](../RE-002-i3929-harness-same-extent-census/bodies.bin)
at file offset 66538. That census used futures-channel 0.3.34. This probe uses
0.3.31. This match cannot establish a unique original crate version.

* Unlinked wrapper positions agree at 71/90. All 70 non-relocation bytes match.
* The independent executable matches 70/90. Five unresolved fields remain.
* The three unlinked helpers agree at 608/712, 243/275 and 12/20. All positions
  outside compiler relocation fields match. No helper or exact function is credited.
* Flipping any wrapper literal or deleting any of the five fields fails qualification.

## Offline replay

Use the same prerequisites and two independent build roots as the
[HTTP probe](../RE-002-node115-tokio-http-pairs/README.md).
Set `u` to the Ubuntu GCC 13.3.0 and binutils 2.42 wrapper directory. Use
`--build` with new roots, or omit that flag for the existing HTTP roots.

```sh
packet=research/work-items/RE-002-node115-tokio-never-receiver
(cd "$packet" && sha256sum -c MANIFEST.sha256)
export CC="$u/gcc" CXX="$u/g++" AR="$u/ar" RANLIB="$u/ranlib"
for root in work/http-pairs-a work/http-pairs-b; do
    python3 -B "$packet/compare.py" --target-dir "$root"
done
```

Both original roots also passed `--strict-local`, which checks recorded object and
executable identities. Routine replay checks original metadata hashes and compares
new objects with their own links before checking stable records and the full
unlinked wrapper. No captured or probe executable ran.
