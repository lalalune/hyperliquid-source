# RE-002 #3929 · Typed queue pop and shared Hyper error cleanup

Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. Static ELF comparison only. Neither executable was run.

## Evidence

The [same-extent census](../RE-002-i3929-harness-same-extent-census/) recorded a 314-byte `futures_channel::mpsc::queue::Queue<T>::pop_spin` at 0x2b939e0. Only one byte outside the 13 relocation fields differed. At offset +155 the control loads the first word of a field into the first argument register. Node #115 passes its address instead. This is the same distinction observed in the [send-stream cleanup](../RE-002-node115-tokio-hyper-stream-error/).

The [typed probe](harness/src/main.rs) retains bounded and unbounded receiver paths for `Result<Bytes, hyper::Error>`, the result and Hyper cleanup functions. It uses the census version of futures-channel 0.3.34, Hyper 0.14.29 and two final-crate codegen units. The compiler emits the pointer-preserving instruction. The complete object section and local executable each match 264 of 314 raw bytes, up from 263 for the original control. All 262 bytes outside relocation fields match. No target-derived operands enter the probe.

Two queue assertion strings and the two independent cleanup paths support the comparison. The direct call at operand +160 reaches 0x2c95bb0. The unwind call at +296 reaches 0x2ca8c70, a 38-byte Result drop whose final jump reaches that same error cleanup. The local executable has the same call pattern and its Result drop agrees on all 34 non-relocation bytes. At 0x2c95bb0 the node error cleanup loads its first word through the incoming pointer. Its 208-byte extent differs from the 175-byte probe function, so no match is claimed for this helper.

All 13 four-byte relocations remain unresolved. The 50 raw mismatches are confined to those fields. These results cannot uniquely identify the compiler flags, Hyper fork or futures-channel release. No version inference is made across separate instantiations. The control comes from the original census bytes with a pinned digest. Each omitted field and every single-byte perturbation outside those fields is rejected.

## Replay

Use rustc 1.95.0, cached locked Cargo sources, GNU readelf, Python 3, pyelftools 0.33 and Capstone 5.0.7. Run from repository root with fresh output paths.

```sh
p=research/work-items/RE-002-node115-tokio-queue-pop
(cd "$p" && sha256sum -c MANIFEST.sha256)
for tag in a b
do
    python3 -B "$p/compare.py" --build --target-dir "work/queue-pop-$tag"
done
```

Two clean locked offline builds also reproduced the [local compiler and linker details](local.json) with `--strict-local`. Default replay validates the local executable against its own compiler sections and requires identical [records](records.json) and [unmodified bytes](bodies.bin). See [offline output](offline.log). Omit `--build` when rechecking an existing root.
