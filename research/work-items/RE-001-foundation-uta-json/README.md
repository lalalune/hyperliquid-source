# RE-001 #3906 · Does the JSON user map preserve the order of technical and treasury?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis based on [map-json](../RE-001-foundation-map-json/) at 6813365673
and the [uta field model](../RE-002-node115-serde-family-b/harness/l/src/misc.rs).
The [allocation](../RE-001-node115-foundation-owner-evidence/functions.tsv)
identifies the duplicate-key arm as foundation. Only this arm is counted.

## Observations

All addresses are ELF VAs. The E8 at 0x2d6f325 in 0x2d6f0f0 reaches the
complete FDE [0x27a0000, 0x27a02f0). After the 0x285f6c0 key reader,
0x27a016f calls 0x1df1600. The byte at result offset 8 is compared
to 2 at 0x27a0179. The free path at 0x27a0256 scales capacity by
eight and then five. The duplicate case loads 13 bytes at 0x5f7454.
The [log](offline.log) records the object hashes and every operand.

| Call site | Target | Bytes | Model |
|---|---|---:|---|
| 0x27a016f | 0x1df1600 | 696 | tuple seed |
| 0x1df1765 | 0x29ac430 | 641 | enum reader |
| 0x29ac4af | 0x1e23d70 | 330 | quoted variant |
| 0x29ac514 | 0x1defce0 | 441 | object variant |

[paths.py](paths.py) follows each compiler call symbol and compares its
full body outside actual relocation fields. Both selectors use the table
at 0x6443ac0, whose pointer and length pairs resolve to technical (9,
0x601e91) then treasury (8, 0x459218). The PC32 addend +4 addresses
the final byte of technical. The format descriptors at 0x64219b8
and 0x64242c0 resolve at +24 to 0x26a13d0 and 0x29b0410. Both 25-byte
methods agree outside their one displacement. The strings are
"a tuple of size 2" and "variant identifier".

## Inference and controls

The independent User to (usize, UtaKind) specialization explains the
40-byte row, number then variant and the error tag 2. A different
word-sized unsigned wrapper could share this layout. The field name
uta is a hypothesis. Reversing only the two tags preserves every byte
of the unlinked map visitor and still matches the tuple and enum
readers outside fields. It leaves 34 and 40 differences outside fields
in the quoted and object selectors respectively. These distinguish
the two orders.

Two builds agree on all 16 saved alt_state_decode objects. One
relocation-qualified visitor, zero raw-equal bodies. 699/752 raw
bytes agree and 696/696 outside 14 four-byte PC32, PLT32 and GOTPCREL
fields with addend -4. The CFI and 36-byte LSDA match, as do the CFI
and LSDAs of the tuple and enum readers. No other same-layout FDE
was found. The combined bytes and destination check rejects all
6,016 bit flips, both one-byte length changes, a one-byte shift and
a redirected call that passes the mask alone.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, GNU binutils and rustc
1.95.0. Start at repository root with fresh paths. The two workspace
packages are rebuilt on each pass using cached locked dependencies.
No captured executable or compiled probe is run.

```sh
set -eu
d=research/work-items/RE-001-foundation-uta-json
export CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4
export RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0'
triple=x86_64-unknown-linux-gnu
deps=$triple/release/deps
out=work/uta-build
for i in a b reverse; do
    h=work/uta-src-$i
    opt=
    if test "$i" = reverse; then opt=--reverse; fi
    python3 -B "$d/stage.py" "$h" $opt
    if test -d "$out"; then
        cargo +1.95.0 clean --offline --release --target "$triple" --target-dir "$out" \
            --manifest-path "$h/Cargo.toml" -p alt_state_decode_bin -p alt_state_decode
    fi
    cargo +1.95.0 build --offline --locked --release --target "$triple" \
        --manifest-path "$h/Cargo.toml" --target-dir "$out"
    mkdir -p "work/uta-$i/$deps"
    cp "$out/$deps"/alt_state_decode_bin-*.alt_state_decode-*.rcgu.o.rcgu.o "work/uta-$i/$deps/"
done
python3 -B "$d/census.py" work/uta-a work/uta-b work/uta-reverse >work/uta.log
cmp work/uta.log "$d/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x27a0000 --stop-address=0x27a02f0 artifacts/node/115/hl-node
```

Append --write to census.py to regenerate bodies.bin and census.json.
Register with `python3 -B "$d/register.py"` and `make catalogue`.

## Limits

No helper or twin credit. The constructor 0x2d9f8e0 is 453 vs 450
bytes, peek_error is 207 vs 102, and read.rs differs in path and
line (597 vs 570). Allocator, panic paths, deeper calls, placement,
personality and whole-component identity remain open. No gate change.
Next isolate the three-byte constructor difference using the
sequence arm at the same caller.
