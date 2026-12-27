# RE-002 #11364 · Frame broadcast unwind

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF VA `0x57e7b00..0x57e7f1a`. The consensus inventory previously
[listed this function without a verdict](../RE-008-node115-consensus-binary-inventory/unwind.tsv).
This is an unwind comparison for the [broadcast model](../RE-008-i3926-link-fanout/README.md).

## Build and result

The direct message literal in the [earlier build](../RE-008-i3926-link-fanout/comparison.log)
emits 1,044 bytes and lacks the cleanup call at +0x3e8. Keeping that
initializer in a separate inlined Rust constructor gives 1,050 bytes.
The two builds use the same types, four codegen units and ThinLTO settings.
The constructor boundary is an inference about the source.

[verify.py](verify.py) selects the named broadcast symbol from the saved
compiler objects. Its FDE must have an initial-location relocation to that
symbol. It checks the CIE personality relocation and the FDE pointer into
the exception section. The [compiler records](frame.json) include the
relocatable CIE, FDE and exception table. Only trailing zero alignment
outside the parsed table is omitted. The common parser checks the CIE,
personality, extent, CFA program, exception table, types, sites and filters.
The 84-byte FDE and 49-byte LSDA agree after parsing. The seven sites
include cleanup landing pads at +0x3e8 and +0x414. All 63 CFA program
byte flips and all 49 table byte flips are rejected.

The [unplaced object body](constructor.bin) agrees at 828 of 1,050 raw
positions. The 11 four-byte compiler fields cover the two cleanup calls,
four Arc releases, clock, tree step, memcmp, queue push and unwind resume.
The verifier checks each call form and destination or slot, without
placing the operands. Of 1,006 fixed bytes, **188 still differ** between
offsets 22 and 295 inclusive. These span the timestamp spill, iterator
setup and register choices. The suffix from offset 296 agrees outside
the fields. No code-window credit, complete link or gate change is claimed.

## Replay

From the repository root with Python 3.12 and rustc 1.95.0 on Linux x86-64,
run the following offline. The build uses the repository's vendored crates.
The release probe and captured node are never run.

```sh
set -eu
p=research/work-items/RE-002-i11364-unwind-sweep-link-fanout
export CARGO_NET_OFFLINE=true
sha256sum -c "$p/MANIFEST.sha256"
python3 -B "$p/verify.py" --rebuild | diff -u "$p/offline.log" -
python3 -B tests/test_link_fanout_115.py
```

Without `--rebuild` the verifier replays the stored records and checks
the [ledger entry](results.tsv). The test suite also compiles and runs
the reconstructed Rust channel test against the 190 model cases.
