# RE-012 · EVM page decode · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fa6c05f8e9`. All addresses are linked ELF VAs. Does the limited decode
wrapper of the [greeting](../RE-012-node115-transport-limited-decode/README.md)
also give 0x26ff830, where the EVM snapshot page decoder is inlined?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) has both rebuild comparisons, four behavior tests and the corruption controls.
- Proof of change: 0x26ff830..0x270000c had no registered window. [After placement](placed.hex) 2,012 of 2,012 bytes are equal with no mask. Before placement 1,755 are. The page destructor 0x26ae7c0 matches in all 132 bytes outside its two relocation fields.
- Runtime logs: [Static checks](offline.log) and [operands](records.json). No captured code executed.

### Observations

Each of the three paths reads a u32 tag through 0x2cd79c0. Tag 0 calls
0x232c140 and passes the address of the row decoder 0x2cd7660 in rdx. Tag 1
stores the niche isize::MIN. Any other tag reports the 9-byte name
`EvmKvsMsg` and the range 0 to 1. Rows take 32 bytes, two boxed byte slices.
0x2ad7140 and 0x2cad9b0 call the wrapper.

### Reconstruction

The [wrapper source](src/main.rs) is the one that gives the greeting and the
[gossip response](../RE-012-node115-transport-response-decode/README.md).
[The message](src/evm.rs) adds only its own enum and decoder. The net-utils
type holds byte vectors with six words per row, so it is not used here. The
tests compare values and errors with it.

This driver uses 9 codegen units, against 6 for the other two wrappers. Ten
units give the same size. A draft with all three messages in one driver did
not give this body at any of 16 unit counts. The target has all of them in
one binary, so the unit split is a fitted setting, not a finding.

### Placement

* 45 operands come from the sibling wrapper 0x27005e0 and six from the
  greeting decoder 0x2ce1590, which uses the same u32 reader and range.
  [The table](rebuild.py) requires the same kind of instruction at each site.
* The other 13 belong to this message. For each a search gives a small set of
  candidates, and exactly one has no call, jump or address load outside the
  compared range.

| Operand | Search | Candidates | Result |
| --- | --- | ---: | --- |
| Scheduler check | Clones of the sibling's callee | 14 | 0x2452dc0 |
| Type name | The string in .rodata | 5 | 0x5f73f2 |
| Row vector | 0x8000 cap, 32-byte rows, callback in r14 | 6 | 0x232c140 |
| Row decoder | Copies of 0x4e04cc0 | 2 | 0x2cd7660 |
| Page destructor | The compiled body | 5 | 0x26ae7c0 |
| Result destructor | Copies of 0x57d6ee0 | 2 | 0x26a8070 |

### Limits

* The row vector, row decoder, u32 reader and result destructor here differ
  from the target and are not compared. The first two use the fork through
  [a bridge](src/bridge.rs).
* The scheduler rule also requires one caller for every other clone. The
  other searches do not.
* Exception metadata is not covered. No component gate changes.

The test forbids reads inside the compared range during prediction. It
changes every operand, tries every other candidate and flips a bit in every
compiler byte of both bodies.

## Reproduce

Cached locked dependencies, Rust 1.95.0 (59807616e 2026-04-14), edition 2021
driver, opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-evm-decode
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/evm-decode-$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$P/Cargo.toml"
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
python3 -B -m unittest -v tests.test_transport_evm_decode_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Next, 0x26fe940 and 0x27005e0 are the last two wrappers of this template.
