# RE-001 #3906 · Signed MessagePack price key in L1Map and SmallMap

Linux x86-64 hl-node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static only, reference 8c5059c459. Foundation / vendored-crates.
Does the numeric key reader at the L1Map call site have the same
signed and zero checks as the SmallMap model?

## Evidence

The [L1Map price probe](../RE-001-node115-foundation-spot-level-map)
had a reader length miss of 851/865. The [SmallMap probe](../RE-001-node115-spot-levels-27ccc70)
matched the key as an unregistered control. Here two fresh builds of
its MIT source and locked dependencies reproduce the helper. All ten
post-ThinLTO map_rows objects agree across runs. Each of the three
indirect calls below uses GOT 0x64e2578, which resolves to the same
complete FDE [0x33ed210,0x33ed571). Count it once.

| Caller | Call |
|---|---|
| 0x373fab0 | 0x373fc21 |
| 0x27ccc70 | 0x27ccde1 |
| 0x279c010 | 0x279c181 |

The signed displacement table at 0x7718c4 has 33 entries for Rust
marker discriminants 0xc0 through 0xe0. Each object arm resolves to
its target instruction. The 0xcf arm at 0x33ed473 byte-swaps the
unsigned 64-bit input before the signed test and jle at 0x33ed4bd.
Zero and integers above i64::MAX take the error path. In contrast,
0xd3 at 0x33ed444 tests for zero before swapping and allows negative
values. The 0xe0 arm at 0x33ed33d sign-extends cl. Success writes
tag 9 at 0x33ed4c6. This supports NonZeroI64 decoding. It does not
establish application-level price validation.

The f32, f64, unit, bool and custom error calls reach 0x3816df0,
0x3822010, 0x37e2600, 0x37d3ac0 and 0x3046740. All five helpers
qualify separately. The EOF descriptor 0x64622f0, format string
0x446a6b, display shim 0x452a050 and Expected vtable 0x646c070
agree. Its method at 0x38db880 references "a nonzero i64" at
0x9451a0, also resolved from the compiled serde_core object.

## Controls and limits

The complete 865-byte STT_FUNC matches 825 bytes raw and all 821
outside 11 four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
Unlinked bytes are in bodies.bin, fields, raw differences, bounds
and bindings in census.json and replay output in offline.log. Each
displacement mutation passes masking and fails the destination list.
A shift, opcode flip, unsigned extension, reversed zero branch and
changed upper-bound condition fail the comparison. The 24-byte CIE
agrees raw. The 100-byte FDE agrees outside its separately checked
CIE reference and PC. No LSDA. The Unexpected display slot resolves
to 0x5c4f380 but its implementation remains unchecked here. No extra
helper credit, raw-identical reader, transitive closure or gate change.

## Reproduce

Run at repository root with fresh directories. Linux x86-64, rustc
1.95.0, Python 3.12, pyelftools 0.33, Capstone 5 and GNU c++filt.
Only static comparison. No capture or candidate execution.

```bash
spot=research/work-items/RE-001-node115-spot-levels-27ccc70
p=research/work-items/RE-001-node115-foundation-nonzero-price
export RUSTFLAGS="-C save-temps -C symbol-mangling-version=v0"
for i in a b; do
  export CARGO_TARGET_DIR="$PWD/work/num75$i"
  (cd "$spot" && cargo +1.95.0 build --release --locked --offline --target x86_64-unknown-linux-gnu -j 5)
  python3 -B "$spot/levels.py" spot "$CARGO_TARGET_DIR/x86_64-unknown-linux-gnu/release/deps" >"work/num75$i.rep"
done
cmp work/num75a.rep work/num75b.rep
python3 -B "$p/rebuild.py" work/num75{a,b} >work/nreplay75.log
cmp "$p/offline.log" work/nreplay75.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
```

Capture uses rebuild.py --write, census.py --register and make catalogue.
