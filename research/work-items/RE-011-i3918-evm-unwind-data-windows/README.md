# RE-011 #3918 · evm: .eh_frame data windows from rebuilt unwind records

Refs #3918 (evm) and #11364 (unwind records). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. New code is MIT. No gate change.

## Result

353 FDEs of evm functions, 24,600 bytes of `.eh_frame`, are registered as 219 data windows in
`research/data-windows/evm-unwind-eh-frame.json` (adjacent records of one owner form one window).
Of the 24,600 bytes, 21,156 are compiled bytes and 3,444 are link fields computed from node addresses
(see Method). Owners, copied from the `.text` windows: evm 229 records, evm/vendored-crates 107,
evm/rust-core 15, evm/rust-alloc 2. 155 of the functions have an exception table (16,487 bytes); each
is equal to the node after filling. They are kept in `lsda.bin` and checked, not registered, as in RE-002.

When the run started, 1,182 registered evm `.text` windows spanned exactly one FDE whose FDE was in no
`.eh_frame` data window. The 140 builds gave 988 of them again. 635 of those 988 were registered
meanwhile by the third RE-002 batch (098b1f304d) and are left out here ("another packet registered
these bytes" in `summary.json`); they are not credited to this packet. After this packet, 216 such
evm windows have no `.eh_frame` data window.

## Method

`extract.py` runs again the harness builds listed in `builds.tsv`: the wave18 revm/alloy census harness
and every packet that registered an evm window in the wanted set and has a `build.sh` or a harness with a
`Cargo.lock` (131 packets, 140 builds, 8 of them chained). It uses the matcher of RE-002-node115-unwind-data-windows/extract.py
unchanged: a compiled function counts when its record has the same compared fields as the node record,
the same size, and code equal outside relocation fields. Symbol names are not used. It stores the FDE and
exception table as they are in the object, with their relocations (`extract/*.json`; the first build in
file order that gives a function wins). Builds that kept nothing record their error tail in `note`: their
scripts need inputs from other builds, crates that are not cached on this box (`--offline`), or
arguments that `builds.tsv` does not give.

The run had two passes (see `offline.log`). Pass 1 ran every `build.sh` under `/bin/sh` with the build
directory as its only argument. Pass 2 reran the 37 builds that had failed with exit 2 and kept nothing,
under bash and with the arguments their READMEs give (RE-008-alt-state-type-decoders `evm` and
`state --features full` at 16 codegen units; RE-011-evm-wire-json-5b61290 compact and pretty at 2 and 3
units). `extract.py` now always uses bash; the pass-1 JSONs got the keys `packet`, `argument` and `env`
from `builds.tsv` afterwards, records unchanged.

A third pass added chained builds: a word `@NAME` in a `builds.tsv` argument is the build directory of
the earlier row NAME, as the READMEs of those packets chain them (RE-011-evm-rmp-signed-5b63fb0 `a` feeds
eip2930, system-mp, rmp-wide and rmp-u64; wire-json compact at 2 units feeds outcome and nested;
json-fields gets its profile argument). It added 14 records. The rmp-wide builds stop with 58 rustc
errors here, so rmp-wide, receipt-mp and rmp-u64 kept nothing. The failed pass-1 JSONs of the eight
chained packets were removed, since their rows were replaced.

`register.py` runs RE-002-node115-unwind-data-windows/register.py unchanged with this packet as its
home. It fills the three PC-relative fields of each FDE: CIE pointer `P - C` (C is the node CIE with
the compiled CIE content and personality, unique), pc_begin `S - P` (S is the start of the registered
`.text` window), LSDA pointer `L - P` (L is read from the node FDE, so this field only repeats the
node). The node bytes are never copied: the filled record must equal the node, else it is left out.
`records.tsv` lists every field with its referent and value.

**Filled bytes are not compiled content.** The windows have `relocations: null`, so the catalogue counts
the 3,444 filled bytes as equal non-relocation bytes, as for the RE-002 and evm-rpc unwind shards.

## Reproduce

```sh
python3 research/work-items/RE-011-i3918-evm-unwind-data-windows/extract.py
python3 research/work-items/RE-011-i3918-evm-unwind-data-windows/register.py
python3 research/work-items/RE-011-i3918-evm-unwind-data-windows/register.py --check
python3 tools/run_tests.py --only tests/test_evm_unwind_data_windows_115.py
```

`extract.py` takes hours and skips builds that already have an extract JSON; delete a JSON to rerun
that build. The builds need rustc 1.95.0 and the locked crates of each harness. `--check` and the test
need only the committed files and the node. Nothing built is executed, and neither is the node.

## Not shown

- The FDEs of the other 216 evm windows: no build listed here gives their record again, or their
  source packet has no harness that builds here.
- Registration of the exception tables.
