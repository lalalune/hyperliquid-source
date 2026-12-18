# RE-002 #3929 · U256 addition modulo a 256-bit integer

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Function and caller observations

| Native FDE | Direct ADDMOD caller | Unlinked agreement | Linked probe agreement |
| --- | --- | --- | --- |
| `0x29fe430` | `0x298fb20` at +129 | 335/343 | 335/343 |
| `0x43c38a0` | `0x432d650` at +160 | 335/343 | 335/343 |

The [checker](compare.py) verifies every slot of the five instruction
tables and 20 source positions against the
[REVM control record](../RE-002-node115-tokio-revm-control-raw/records.json).
Opcode 8 in tables `0x6441210` and `0x6441f00` selects the first caller.
Tables `0x6485ef8` and `0x6486c60` select the second. Each caller makes a
direct call to the corresponding 343-byte FDE. The fifth table selects
another handler, outside this comparison.

The [unaltered compiler sections](bodies.bin) have identical content.
The [two consumers](batch.rs) and [in-place operations](calc.rs) produce
two distinct local `ruint::Uint::add_mod` symbols in one linked program.
The [build record](local.json) retains their individual objects, symbols,
linked comparisons, addresses and hashes. The two linked addresses in
the reference run are `0x18a50` and `0x1f090`. The assignment of the
consumers to the two native functions is interchangeable. The linker
operates entirely on local objects. No target operand enters the build.

Both four-byte GOTPCREL fields in each section differ. Offsets 206
and 313 correspond to `div_rem_by_ref` and `div_rem_bits_plus_one`.
On #115, slots `0x64dfb80` and `0x64e6f50` reach `0x144dde0` and
`0x43c1f50`. These paths agree in every literal byte of both division
helpers, with 5,735/5,874 and 6,333/6,477 raw bytes respectively.
Existing [division](../RE-002-node115-ruint-div-link/) and
[modular arithmetic](../RE-002-i3929-ruint-modular-division/)
evidence retains those functions. No helper, caller or placement
credit is added here. Neither new function is byte-exact.

## Controls and limits

The [raw comparison](records.json) includes 1.20.1 and 1.19.0 results.
Both releases reproduce the same literal bytes. The actual release
and private consumers remain unknown. With a single consumer codegen
unit, both same-length functions miss offsets 186 through 195 in
addition to the fields. Each single-bit literal change, dropping
either field, shifting the window and substituting the EXP helper
fails. The two 655-byte native EXP helpers at `0x29fcfb0` and
`0x43bec00` remain unresolved. The two releases produce 654 and 653
bytes for the corresponding exponentiation calculation.

## Offline replay

Use Python 3.12+, pyelftools 0.33, Capstone 5.0.7, rustc 1.95.0,
GNU readelf and a C linker driver. Put the official crates.io
archives [ruint 1.20.1](https://crates.io/crates/ruint/1.20.1),
[ruint 1.19.0](https://crates.io/crates/ruint/1.19.0) and
[ruint-macro 1.2.1](https://crates.io/crates/ruint-macro/1.2.1)
in the directory named by `c`. The [builder](build.py) checks
all three registry digests before use. The [driver](driver.rs) and
[linker wrapper](capture.py) retain both consumers under ThinLTO.
The target and the resulting programs remain unexecuted.

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-ruint-add-mod
b=$(mktemp -d "$PWD/work/ruint-add-mod.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --archives "$c" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
diff -qr "$b/first" "$b/second"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [offline log](offline.log) uses `--strict-local` to also check
the reference build artifacts. [ruint](RUINT-LICENSE-MIT) and
[Rust](RUST-LICENSE-MIT) retain their upstream licenses.
