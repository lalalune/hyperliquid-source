# RE-001 #3906 · Four foundation Content map entries with u64 values

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6cd3e447ba. How far down the key call chain must a comparison
go to distinguish the newtype layers in these four foundation readers?

## Observations

| Caller → call site | Entry FDE, exclusive end | Key → inner | Raw | Outside fields |
| --- | --- | --- | --- | --- |
| 0x3752440 → 0x375250d | 0x3b737e0..0x3b73a66 | 0x3a9ef50 → 0x3aa22d0 | 586/646 | 586/586 |
| 0x37333b0 → 0x373346d | 0x3b73a70..0x3b73d33 | 0x3a9d880 → 0x3aa0d20 | 639/707 | 639/639 |
| 0x375e220 → 0x375e2f0 | 0x3b75c20..0x3b75e49 | 0x3a9c8b0 → 0x398c560 | 485/553 | 485/485 |
| 0x3750910 → 0x37509e2 | 0x3b75e50..0x3b76024 | 0x3a9d990 → 0x3a9ce00 | 408/468 | 408/408 |

Each caller clamps its count at 32,768, consistent with the 1 MiB
preallocation limit for 32-byte rows. Each entry advances a cursor
by 64 bytes, compares a byte with 0x16, calls its key helper and has
two sites for the same value reader. The first two use 0x396fb20 and
the last two use 0x396ef80. All four have four Content cleanup edges
to 0x3b62630. The text variants have two additional calls through
0x64df4a0. The overflow Location at 0x6473b50 agrees with the compiler
on the path suffix src/private/de.rs, line 1641, column 21.

## Interpretation and controls

The [MIT probe](src/lib.rs) instantiates the repository SmallMap with
owned Serde Content, a newtype u64 value and two model keys, User and
Wrap of UnvalidatedString. MessagePack error layout explains the first
two rows and JSON the last two. Key, inner key, value and Content drop
bodies all match outside their own relocation fields in this build.
The types model layout and call structure. Original domain names remain
unknown. Only the four entry FDEs are submitted.

* Replacing User with Address still reproduces both entries. Its first
  key helper is 627 vs 235 bytes for MessagePack and 323 vs 237 for JSON.
* Removing Wrap from the MessagePack text key still reproduces the entry
  and first key helper. The next helper is 296 vs 271 bytes.
* Adding another Wrap reproduces even that second helper. The two
  consecutive 271-byte newtype helpers share one compiled body hash.
  Following the next call to 0x398c430 distinguishes the models. The
  extra wrapper gives 271 bytes where the single wrapper gives the
  matching 296-byte string reader.

Two fresh four-unit builds have identical map objects. Four distinct
entry bodies give 2,118/2,374 raw and 2,118/2,118 outside 64 four-byte
PLT32, PC32 and GOTPCREL fields with addend -4. None is raw identical.
[Records](census.json) and [output](offline.log) preserve both hashes,
comparison counts, ordered destinations and exception tables. The checker
verifies field placement, helper calls, GOT destinations, the unwind
import, CFI outside address references and LSDA. A one-byte shift and
an opcode flip fail comparison. Each flipped displacement passes masking
but fails the destination check. Recursive helper bindings, other data,
vtables, build paths and final linking remain open. No gate change.

## Reproduction

Linux x86-64, rustc 1.95.0, LLVM 22.1.2, Python 3.12 with assertions,
pyelftools, Capstone 5 and GNU c++filt. Use fresh directories from
the repository root. The two map builds share the locked offline
dependency build. No captured or probe binary runs.

```sh
p=research/work-items/RE-001-node115-foundation-content-u64-entries
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
python3 -B research/work-items/RE-001-foundation-map-json/stage.py work/srows29
CARGO_INCREMENTAL=0 CARGO_BUILD_JOBS=4 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path work/srows29/Cargo.toml --target-dir work/rows29a
for i in a b; do bash "$p/build.sh" work/xentries29$i work/rows29a; done
python3 -B "$p/compare.py" work/xentries29{a,b} >work/repeatxentries29.log
cmp "$p/offline.log" work/repeatxentries29.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture used compare.py --write. Register through census.py
--register and regenerate with make catalogue.
