# RE-006 #3915 • TWAP MessagePack placement and unwind on node 115

Orderbook, Linux x86-64, ELF virtual addresses. Static comparison against
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 34876bfa58. Can the named writer rebuild account for the
upper copies including both anonymous side strings, the hex GOT slot and
the call chain from order to spec to duration and optional slice price?

## Reproduce

From the repository root. No captured code or compiled writer runs.
The script uses two fresh build directories and compares the selected
STT_FUNC sections, RELAs, literal bytes, CIEs and FDEs between them.

```sh
d=research/work-items/RE-006-i3915-twap-link
python3 "$d/verify.py" >work/twap-link.log
diff -u "$d/offline.log" work/twap-link.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -m unittest tests.test_orderbook_twap_writers_115 tests.test_orderbook_fde_wave4_115
```

Equivalent build per directory, with separate paths for A and B. Use
`--objects work/i7/A work/i7/B` for replay with these outputs. The
`--register` option regenerates the placed blob and replaces the existing
IDs via tools/byte_windows_io.py. Run make catalogue after registration.

```sh
for t in A B; do
  RUSTFLAGS='-C save-temps' cargo +1.95.0 rustc --release --bin named -j4 --offline --locked \
    --target-dir "work/i7/$t" \
    --manifest-path research/work-items/RE-006-node115-orderbook-twap-writers/harness/Cargo.toml \
    -- -Cmetadata=twap
done
```

Reuse the repository MIT [Rust harness](../RE-006-node115-orderbook-twap-writers/harness/src/twap.rs)
and its Cargo.lock. Release uses opt-level 3, overflow checks, ThinLTO,
16 codegen units. The ordinary release build with save-temps here gave
661 bytes for the owned order writer versus 970 required. Adding the
metadata discriminator to the named binary reproduces both specializations.
This is a build recipe. The original crate identity and flags remain unknown.
Seven additional prior body hashes and relocation shapes come from
[wave 4](../RE-006-node115-orderbook-fde-wave4/README.md). All fourteen
placements start from freshly compiled code.

## Evidence

| Inferred writer | Owned Vec VA | Borrowed Vec VA |
| --- | --- | --- |
| TwapOrder, first copy | 0x5a0e240 | 0x5a0df20 |
| TwapOrder, second copy | 0x5a0e610 | 0x5a0e9e0 |
| spec field s | 0x5aadc20 | 0x5aaea80 |
| duration d | 0x5aad830 | 0x5aafa10 |
| slice price sp | 0x5ab02c0 | 0x5aae170 |
| executed notional E | 0x5aaf290 | 0x5aaf910 |
| executed size S | 0x5aaff60 | 0x5aafe20 |

[offline.log](offline.log) lists all half-open extents, incoming calls,
SHA-256 pairs, RELAs as hex offset/type/role/destination, and full linked
frame bytes. The four outer callers distinguish physical order copies.
Two source sections each have aliases. No market assignment follows.
The calls at order +0x210 use the exact compiled field symbols. The spec
calls at +0x2e1/+0x2f9 and +0x2c6/+0x2e3 use the compiled d/sp symbols.
Two outside state callers independently select the spec, E and S in
that order. The borrowed E/S bodies have the same unplaced hash but
different object keys. Assigning them by code alone would be ambiguous.

PLT32 assignments use the named nested symbols above, the 322-byte
[Side comparison](../RE-012-node115-state-encoders/records.json), the
registered raw-equal rmp 0.8.14 Marker at 0x57d0b20 and named operands
from other rebuilt callers. verify.py rechecks those caller extents,
source hashes and all bytes outside their prior relocation lists.
The selected Vec mode distinguishes the two families of rmp helpers.
The GOTPCREL witness at 0x55e7ed0+0xbf leads to 0x64e4d08. Its ELF
RELATIVE addend is 0x2eabb50, where +0x39 addresses the lowercase hex
alphabet. See the [hex binding](../RE-002-node115-rust-impl-serde-hex-bindings/README.md).

PC32 placements use object literals and the last matching .rodata contexts
in this ELF. The two undefined anonymous references at borrowed spec
+0x22e/+0x256 resolve across codegen units to A and B respectively.
The adjacent BBidAAsk bytes select 0x935ec9 and 0x935ec5. These pool
anchors, writer assignments, caller sites and helper addresses depend
on inspection of this target. No independent linker layout is inferred.

## Results and limitations

12 compiled sections cover 14 existing physical FDEs. 7,210/7,847
bytes equal before placement, 7,847/7,847 after applying 163 signed
four-byte S+A-P fields with A=-4 (slot address for GOTPCREL). No final
masks. The 880 FDE bytes match after placing only CIE distance and
initial PC. The shared 24-byte zR CIE matches once. No LSDA is present.
The 278 controls cover each field, truncation, first-byte damage, missing
RELA, changed addend, four frame corruptions per copy and three key swaps.
Registry replacements retain prior candidates and add zero extents.

This resolves the direct operands within these bodies. It leaves full
callee equivalence, ELF section placement, runtime dispatch, other state
writers and component ownership open. No gate change. Next compare
0x5a0bcd0 and 0x5a0c010 where the Time newtype is passed out of line.
