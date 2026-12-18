# RE-002 #3929 · REVM EXP and host gas parameters

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Observations

Opcode 10 in tables `0x6441210` and `0x6441f00` selects one complete
333-byte FDE at `0x298f6a0`. The [original compiler body](bodies.bin)
agrees on 330 raw bytes, including all 329 bytes outside a single
unresolved R_X86_64_PLT32 field at offset 274. One zero in that
four-byte field happens to match. The field remains unchanged. No
complete function is byte-exact.

The [comparison](compare.py) identifies all five instruction tables
using the [opcode reader](../RE-002-node115-tokio-revm-control-raw/compare.py),
64 distinct matching PUSH, DUP and SWAP bodies, and four source
positions per table. The [records](records.json) include field,
helper, source position and control evidence. Replacing the EXP slot
with any of the other 255 slots in either table fails. The checker
also rejects a one-byte shift, omitting the field and each of 329
single-bit literal mutations.

## Build and controls

The [compiler probe](compile_probe.py) uses the Wave 6 dependencies
with revm-interpreter and revm-context 41.0.0, and the
[host probe](../RE-002-node115-tokio-revm-host-dispatch/probe.rs)
with EmptyDB. An [additional reference](power.rs) to the public
`U256::pow` method lets the compiler emit a separate
`wrapping_pow` helper. Without the reference, the compiler inlines
the arithmetic and produces a 979-byte EXP handler. Both boxed and
borrowed forwarding local contexts produce the same 333-byte body.

The host gas parameter read uses offset `0x250`, independently
computed by Rust's `offset_of!` in the host probe. The stock local
context yields a 333-byte body with offset `0x270`. This fails on a
literal byte at offset `0xb6`. The two forwarding probes give
compatible layouts without identifying the original host.

The native direct call at `0x298f7b1` reaches a 655-byte function at
`0x29fcfb0`. The compiler helper is 705 bytes. The original release,
helper identity and placement remain unknown. There is no helper or
linker credit. The other three tables and their EXP implementations
are outside this comparison.

## Offline verification

Use the Wave 6 release/deps directory d described in the
[host instructions](../RE-002-node115-tokio-revm-host-dispatch/README.md),
rustc 1.95.0, a C linker driver, GNU binutils, Python 3.11+,
pyelftools 0.33 and Capstone 5.0.7. The
[linker wrapper](../RE-002-node115-tokio-revm-storage-copy/capture.py)
captures ThinLTO objects from the [driver](driver.rs). No target or
probe binary is executed.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-revm-exp
b=$(mktemp -d "$PWD/work/revm-exp.XXXXXXXX")
for k in first second; do
  python3 -B "$p/compile_probe.py" --deps "$d" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [two builds](offline.log) used the same prebuilt inputs in
independent output roots. Use `--strict-local` with those inputs to
verify the exact [local artifact hashes](local.json).
