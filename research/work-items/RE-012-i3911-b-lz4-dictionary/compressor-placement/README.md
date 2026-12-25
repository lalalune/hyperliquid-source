# RE-012 #3911 TCP writer LZ4 compiler placement

Transport, Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and reference base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Static offline comparison. No probe, node or visor execution.

## Evidence

Change types: non-ui

Proof of change: the overflow census registered four masked dependency
windows using 0.14.0. The [location proof](../../RE-002-node115-dep-vendored-crates-lz4-flex-proof/README.md)
found incompatible coordinates there and checked 0.11.6 by following native
displacements. Here two separate builds of 0.11.6 produce identical selected
sections and resolved field lists. Placement computes all 131 fields from
object relocations and a conditional layout before comparing the complete
functions. No masks. The four incoming FF15 calls in offline.log bind
listener and client writers through RELATIVE slots 0x64e77a0 and 0x64e77a8.

| ELF VA interval, end exclusive | offset in placed.bin | raw equal before | after | fields |
|---|---:|---:|---:|---:|
| 477e5c0..477e6d4 | 0 | 236 | 276/276 | 10 |
| 477e950..477f036 | 276 | 1546 | 1766/1766 | 56 |
| 477f040..477f746 | 2042 | 1580 | 1798/1798 | 56 |
| 477f750..477f8ba | 3840 | 326 | 362/362 | 9 |

The header locates FDEs. The FDE initial PC and range validate every
extent, including the separately registered match counter at 0x477e7c0.
Each records.json field gives section offset, ELF kind, symbol role or
data key, destination VA and rejected duplicate VAs. Signed little-endian
S - 4 - P uses the actual -4 addend. PLT32 uses the three prior helper
placements. GOTPCREL uses memcpy's dynamic binding and unique GOT RELATIVE
slots for the six previously inferred panic roles. PC32 uses unique literal
bytes or a relocated path suffix below src/ plus line and column. Of three
copies of compress.rs 629,15 the nearest to the median of singleton records
is 0x6497150. Both alternatives fail independently in each driver.
The prior layout was informed by target analysis. This tests its consistency,
without claiming independent discovery of the helper addresses.

Test results: 3,688 to 4,202 identical positions. All 131 single-destination
+1 changes, four duplicate substitutions and 4,202 individual low-bit flips
break equality. All sections fully disassemble. The archive license is
retained. No change to global registry or gates.

Runtime logs: [offline.log](offline.log) and [records.json](records.json)
retain versions, FDEs, call bytes, unplaced compiler bytes, comparisons and
controls. [placed.bin](placed.bin) is generated from the rlibs alone with
the described layout.

## Reproduce

Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32, GNU ar,
rustc 1.95.0. From repository root stage the official package once.
The replay checks the archive digest and uses the existing MIT probe,
edition 2021, opt-level 3, 16 CGUs, overflow checks and features std,
safe-encode, safe-decode, checked-decode. No Cargo dependency resolution.

```sh
mkdir -p work/lzproof
uv pip install --target work/lzproof/py pyelftools==0.32 --index-url https://pypi.org/simple
curl -fsSL https://static.crates.io/crates/lz4_flex/lz4_flex-0.11.6.crate -o work/lzproof/0.11.6.crate
p=research/work-items/RE-012-i3911-b-lz4-dictionary/compressor-placement
PYTHONPATH=work/lzproof/py python3 "$p/replay.py" >work/lzproof/offline.log
for f in offline.log records.json placed.bin; do cmp "$p/$f" "work/lzproof/$f" || exit 1; done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Controller proposal for node115-ovf-vendor-{477e5c0,477e950,477f040,477f750}
in table order, retain foundation / vendored-crates attribution and upgrade
to raw agreement with this compatible candidate. No additional extent or
first-party credit. Exact private version, panic implementations, caller
poll extent mismatches, unwind and whole ELF identity remain open. Next
test placement of the bounded decoder reached by the RPC reader.
