# RE-001 #3914 · tag-3 extended address set

The missing initializer at ELF VA `0x46e7ec0..0x46e7fd5` is reproducible as an
owned clone of a four-key set chained with one additional address and collected
into a new ordered set. This adds one 277-byte l1-shared comparison on Linux
x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base revision `51380396669285a5593aaed6525116922d3c9dec`.

## Observations

The initial RELATIVE pointer at `0x64fdb90` names the selected FDE. Its first
load reads the once word at `0x64fdb48`. The cell at `0x64fdb30` starts with
the initializer pointer to `0x46e83c0`. After initialization the code tests
length at +16, checks the root for null and passes root and height to
`0x391c6a0`. The 16 bytes at `0x7db8d2` and the trailing immediate at
function offset +238 give `66be52ec79f829cc88e5778a255e2cb9492798fd`.
The call to `0x451de70` consumes the resulting iterator state.

[RE-015](../RE-015-node115-chain-set-selectors/README.md) established this
address, the key and the selector relationships. We reuse the independent
[set2 Rust implementation](../RE-010-node115-chain-ext-address-sets/probe/src/main.rs).
The new source is in `probe/src/main.rs`. Rust types and names are inferences.
A bin-only build emitted a 436-byte collector with a direct sort call. Building
the slice reference in `probe/src/lib.rs` makes the stable sort instance
available upstream and reproduces the 437-byte collector with an indirect call.

## Evidence

Change types: non-ui

Test results: From the repository root on Linux x86-64 with Python 3.12.3,
GNU binutils 2.42 and rustc 1.95.0 (59807616e), run

```sh
d=research/work-items/RE-001-node115-l1shared-high-tag3
python3 -B "$d/verify.py"
python3 -B -O -m unittest -v tests/test_l1_shared_high_tag3_115.py
(cd "$d/probe" && CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$(mktemp -d)" cargo test --offline --locked)
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: Two fresh offline release builds with empty Cargo homes,
opt-level 3, ThinLTO, 16 codegen units, checked overflow, vendored
tikv-jemallocator 0.6.0 and linker `--emit-relocs` produced identical
excerpts and records. The complete FDE in each ELF has **218/277 raw**
and **217/217 non-relocation** bytes equal. `body.bin` is the unmodified
linked probe excerpt. `records.json` lists all raw differences, symbols,
ELF addends, destinations and masks. No target operand enters the build.

Runtime logs: [offline.log](offline.log) records the static comparisons,
48 rejected mutations and tests. Only the independent Rust tests run.
The verifier checks all 15 disp32 fields against the probe's `.rela.text`
and both instruction encodings. The stripped node retains no equivalent
text relocation table, so its kinds follow from instruction form and
destination. Eleven PC32 fields include two compares with an extra byte
after the displacement. Two PLT32 calls go to clone and collect. Two
GOTPCREL calls resolve through RELATIVE entries to Once and unwrap.
Both Location paths, lines and columns, the vtable header and callbacks,
the initial cells and the extra address are checked. The verifier compares
the seven endpoint bodies over their full FDEs outside their own emitted
relocations. None adds registry credit here.

## Limits

This checks one initializer. Transitive helper relocations, unwind actions,
concurrent behavior, caller permissions and a complete component census
remain open. Identity stays false. A next question is whether every inlined
consumer uses the same root and length layout after the once call.
