# RE-002 #3929 · Alloy TxEip2930 RLP field encoder

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

## Complete FDE at 0x142faa0

The [compiler section](bodies.bin) for alloy-consensus 2.1.1
`<TxEip2930 as RlpEcdsaEncodableTx>::rlp_encode_fields` matches 1,844
of 1,860 raw bytes. All 16 differences are in four unplaced fields.
The object retains its zero displacements. No target operand enters the
compiler inputs. The complete function remains short of byte equality.

The [prior p01 comparison](../RE-002-i3929-p01-alloy-consensus-rlp/README.md)
identified this additional role but left it outside that packet. The
[new probe](encode.rs) retains typed references to four pairs of public
length and encoding functions. The [checker](compare.py) binds each
pair through its object relocations and validates the seven other FDEs
as controls. The other three encoder bodies agree byte for byte with
the p01 input sections. This packet claims only the EIP-2930 encoder.

The caller at `0x29886c0` uses the length helper at `0x14301f0` twice
and the measured field encoder once. The [records](records.json)
preserve those native calls, the supplied compiler fields and every
difference. Among 11 equal-length FDEs, only the selected function
matches all literal bytes. Tests reject 1,844 individual one-bit
mutations, four field omissions and a one-byte shift.

| Offset | Compiler field | Native observation |
| --- | --- | --- |
| 1837 | PC32 | `0x63f49c8` points to alloy-eip2930/src/lib.rs at 15:68 |
| 1843 | GOTPCREL | `0x64df520` points to `0x1681da0` |
| 1850 | PC32 | `0x63f4a58` points to alloy-rlp/src/encode.rs at 409:9 |
| 1856 | GOTPCREL | `0x64df520` points to `0x1681da0` |

All fields have width four and addend −4. The compiler names the
GOT references as panic_const_add_overflow. No location, slot, call
or related function receives extra credit.

## Independent release checks

| ruint | alloy-eip2930 | Raw agreement | Source positions |
| --- | --- | --- | --- |
| 1.20.1 | 0.2.3 | 1,844/1,860 | Both agree |
| 1.20.0 | 0.2.3 | 1,844/1,860 | Both agree |
| 1.21.1 | 0.2.3 | 1,389/1,860 | Both agree |
| 1.20.1 | 0.2.4 | 1,844/1,860 | Derive moves to 19:68 |

The later ruint control differs at 455 non-relocation bytes.
The moved derive retains identical code despite incompatible location
metadata. Neither the precise upstream revision nor the full dependency
graph is established.

## Offline reproduction

Use rustc and Cargo 1.95.0, cc, GNU ld and readelf, Python 3.12+,
pyelftools 0.33 and Capstone 5.0.7. Prepopulate the Cargo registry cache
for the four lockfiles. Set `c` to a directory containing the crates.io
archives `ruint-1.20.0.crate`, `ruint-1.20.1.crate` and
`ruint-1.21.1.crate`, each pinned in [build.py](build.py).

```bash
set -eu
p=research/work-items/RE-002-node115-tokio-alloy-2930
b=$(mktemp -d "$PWD/work/alloy-2930.XXXXXXXX")
for k in first second; do
  python3 -B "$p/build.py" --archives "$c" --target-dir "$b/$k"
  python3 -B "$p/compare.py" --target-dir "$b/$k"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [linker wrapper](capture.py) retains the original ThinLTO objects.
GNU ld with `-r` collects the reference graph. Neither the probe nor
the captured node is executed. The [offline checks](offline.log) used
two clean roots. The [first](local.json) and [second](second.json)
builds retain their original Cargo filename prefixes. The prefixes
differ between roots. All 76 object hashes, four combined object hashes
and four linked executable hashes agree across the pair. Ordinary replay
checks deterministic evidence. Add `--strict-local` to require those
same build hashes, ignoring only the Cargo prefix on each filename.

Upstream licenses are retained for [Alloy](ALLOY-LICENSE-APACHE),
[ruint](RUINT-LICENSE-MIT) and [Rust](RUST-LICENSE-MIT).
