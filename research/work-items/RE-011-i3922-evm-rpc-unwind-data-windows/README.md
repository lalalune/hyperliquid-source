# RE-011 #3922 · evm-rpc: .eh_frame data windows from rebuilt unwind records

Refs #3922 (evm-rpc) and #11364 (unwind records). Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. New code is MIT. No gate change.

## Result

176 FDEs of evm-rpc functions, 11,712 bytes of `.eh_frame`, are registered as 120 data windows in
`research/data-windows/evm-rpc-unwind-eh-frame.json` (adjacent records of one owner form one window).
Before this packet, the FDEs of only 10 of the 211 functions in the evm-rpc inventory
(RE-011-i3922-evm-rpc-function-inventory) sat inside an `.eh_frame` data window; now 57 do. The other
129 records belong to evm-rpc `.text` windows that carry a dependency tag (vendored-crates 111,
rust-core 17, rust-std 1), and their data windows carry the same owner.

Of the 11,712 bytes, 9,756 are compiled bytes and 1,956 are link fields computed from node addresses
(see Method). 137 of the functions have an exception table, 7,292 bytes; each is equal to the node
after filling (none has a type entry), and they are kept in `lsda.bin` and checked, not registered,
as in RE-002 (one more window per table would grow the registry). No record was left out.

## Method

`extract.py` runs the builds of 12 evm-rpc harness packets again (the 10 `build.sh` captures of
RE-001-i11364-evm-rpc-batch4-unwind and -harness-unwind, the `cargo rustc --bin h174d300 -C save-temps`
build of RE-011-i3922-forwarder-response-drops and the `RUSTFLAGS=-C save-temps` build of
RE-011-i3922-jsonrpsee-server-glue). The wanted set is every node115 `.text` window of component
evm-rpc whose extent is one FDE and whose FDE is not yet in an `.eh_frame` data window (430). For
those it uses the matcher of RE-002-node115-unwind-data-windows/extract.py unchanged: a compiled
function counts when its record has the same compared fields as the node record, the same size, and
code equal outside relocation fields. It stores the FDE and exception table as they are in the object,
with their relocations (`extract/*.json`; the first build in file order that gives a function wins).

`register.py` runs RE-002-node115-unwind-data-windows/register.py unchanged with this packet as its
home. It fills the three PC-relative fields of each FDE: CIE pointer `P - C` (C is the node CIE with
the compiled CIE content and personality, unique), pc_begin `S - P` (S is the start of the registered
`.text` window), LSDA pointer `L - P` (L is read from the node FDE, so this field only repeats the
node). The node bytes are never copied: the filled record must equal the node, else it is left out.
`records.tsv` lists every field with its referent and value. Owners are copied from the `.text`
windows at registration; `register.py --check` reports stale owners and `--refresh-owners` updates them.

## Reproduce

```sh
python3 research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/extract.py
python3 research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/register.py
python3 research/work-items/RE-011-i3922-evm-rpc-unwind-data-windows/register.py --check
python3 tools/run_tests.py --only tests/test_evm_rpc_unwind_data_windows_115.py
```

`extract.py` takes about 20 minutes and 11 GB of build output here; the builds need rustc 1.95.0 and
the locked crates of each harness. `--check` and the test need only the committed files and the node.
[offline.log](offline.log) is the raw output of the run behind these numbers. Nothing built is
executed, and neither is the node.

## Not shown

- The FDEs of the other 154 inventory functions: their source packets (relocations waves, identity
  batches 5 to 8, exact-copy registrations, JSON writers) have no harness build here, or their record
  differs from the node.
- Registration of the exception tables.
