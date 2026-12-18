# RE-001 #3929 · MessagePack ValueState with a 12-byte second row

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference ea08a19031. Foundation allocation, vendored-crates dependency.
One S3 residual with empty attribution. Static analysis and offline builds only.

## Evidence

ELF VAs. Calls at 0x32c9983 and 0x375c3cf from the FDEs at 0x32c9790 and
0x375c2c0 reach 0x30cbcf0..0x30cd248. The existing tuple and Rows labels
in RE-008-alt-vote-trackers are shared layout models. They do not fix
the nested types here. The reader references vks and hvs at 0x796429
and 0x79642c, and a slice at 0x6464de0 pointing to the 33-byte diagnostic
`struct ValueState with 2 elements`. It calls the byte-sequence visitor
0x2ffcd40 at 0x30cc63a. Calls into 0x3389430 and 0x32a3c40 correspond
to Rows over the second and first map respectively.

The registered 0x333a320 reader is the same length. Its cleanup multiplies
the second capacity by 20. Here 0x30cc1ab shifts RAX left by 2 and
0x30cc1af computes RSI = RAX + 2*RAX before the allocator call through
0x64df4a0. The 12-byte stride and [pair drop](../RE-001-node115-foundation-l1pair-drop-variants/)
at 0x300f6f0 with strides 32 and 12 suggest the Address, NoVoter, Time
specialization present in TrackersA. This is a layout inference. The
comparison does not distinguish all equal-size types.

## Implementation and comparison

[stage.py](stage.py) extends the MIT [foundation sequence probe](../RE-001-foundation-value-seq/)
with that ValueState and consuming tree walks over both maps. It reuses
the unchanged RE-008-alt-vote-trackers harness, derives, allocator,
rmp-serde 1.3.0, lockfile and checked-overflow ThinLTO release settings.
Two fresh builds agree on the post-LTO symbol, fields, tables and unwind.

One relocation-qualified function, zero raw-identical, zero unmatched.
5,173/5,464 bytes raw and 5,160/5,160 outside fields agree. The 76
compiler disp32 fields are PC32, PLT32 or GOTPCREL. Addends are -4 except
+0xef with 896 for the second table. [edges.txt](edges.txt) pins the
observed destinations in ELF relocation order. [comparison.json](comparison.json)
pairs each with its compiled symbol. Placing these operands reproduces
the function. The 225 and 18 jump-table entries at 0x688a48 and 0x688dcc
are separately rebuilt from object relocations and agree. Their 972 bytes
are excluded. CFI and exception data compare equal. Shift, truncation,
5,464 code mutations and 243 table mutations fail equality checks.

## Reproduce

From repository root with Python 3.12, Capstone 5, pyelftools 0.33 and
rustc 1.95.0. Use fresh work directories. No harness or node execution.

```sh
set -eo pipefail
p=research/work-items/RE-001-node115-residual-time-votes
python3 "$p/stage.py" work/i59value
for dir in work/i59va work/i59vb; do
  (export CARGO_TARGET_DIR="$PWD/$dir" RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
   cd work/i59value
   cargo +1.95.0 build -j4 --release --offline --locked --target x86_64-unknown-linux-gnu)
done
python3 "$p/check.py" work/i59va work/i59vb | diff -u "$p/offline.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--register` to the checker command and run `make catalogue` for
registration.

## Results and limitations

The checker verifies the direct destinations, GOT bindings and expected
vtable header and method pointer. Some targets are known only as FDE
starts. No new helper, vtable, diagnostic data, relocation section or
caller credit. Original type names, full helper identity, indirect callers
and whole-ELF layout stay open. No gate change. Next distinguish the two
Rows visitors by tracing their nested tuple decoders.
