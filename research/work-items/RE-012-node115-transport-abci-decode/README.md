# RE-012 · ABCI greeting decode · Issue #3911

Component transport. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `fa6c05f8e9`. All addresses are linked ELF VAs. Does the limited decode
wrapper of the [greeting](../RE-012-node115-transport-limited-decode/README.md)
also give 0x26fe940, which decodes the ABCI stream greeting?

## Evidence

- Change types: non-ui
- Test results: [Offline log](offline.log) has both rebuild comparisons, four behavior tests and the corruption controls.
- Proof of change: 0x26fe940..0x26ff205 had no registered window. [After placement](placed.hex) 2,245 of 2,245 bytes are equal with no mask. Before placement 2,016 are. Destructors 0x4f33bb0, 0x4f2d8c0 and 0x4f34450 match in all 530 bytes outside their relocation fields.
- Runtime logs: [Static checks](offline.log) and [operands](records.json). No captured code executed.

### Observations

* The value takes 160 bytes. An error is the niche 0x8000000000000005 in its
  first word. The five variants without a byte vector take the niches below it.
* The value destructor 0x26b1a50 frees a byte vector at +0 and then matches a
  second tag at +0x18. So the hash is stored inline. In net-utils it is a box,
  which gives a 40-byte value.
* One hash variant frees two vectors of 72-byte rows. One frees a box of
  0x1830 bytes. One passes two maps, 32 bytes apart, to 0x26b7430.
* Each map frees 96-byte rows, or walks a tree when its first word is the
  niche isize::MIN.
* 0x2b688b4 calls the wrapper.

### Reconstruction

The [wrapper source](src/main.rs) is the one that gives the other messages.
[The greeting](src/abci.rs) has the ownership above and converts from the
net-utils decoder. The tests compare values and errors with that decoder.

This driver uses 8 codegen units. Units 2, 5 and 14 give the same wrapper
body. The target has every message in one binary, so the unit split is a
fitted setting, not a finding.

### Placement

* 48 operands come from the sibling wrapper 0x27005e0. [The table](rebuild.py)
  requires the same kind of instruction at each site.
* The other 8 belong to this message. For each a search gives a set of
  candidates, and the rest have a call, jump, address load or pointer outside
  the compared range.

| Operand | Search | Candidates | Result |
| --- | --- | ---: | --- |
| Scheduler check | Clones of the sibling's callee | 14 | 0x2452bc0 |
| Decoder | Functions that load the name AbciStreamGreeting | 2 | 0x2ceaf00 |
| Value destructor | Functions under 400 bytes that free 0x1830 bytes | 16 | 0x26b1a50 |
| Result destructor | The same list | 16 | 0x26aa030 |

Two destructors are left in that list. The longer one also frees the error,
so it is the one for the result.

### Limits

* The decoder 0x2ceaf00 is not compared. The driver reads through
  [a bridge](src/bridge.rs) to the fork.
* The wrapper's own two destructors are not matched. They inline the hash,
  while the compiled ones call it. The three matched destructors are other
  copies, reached from 0x4fc0160.
* The bound of 64 rows for a small map comes from the peer set at 0x2dd2980
  and is an assumption here. Which end of a map is which is not known either.
* Exception metadata is not covered. No component gate changes.

The test forbids reads inside the compared range during prediction. It
changes every operand, tries every other candidate and flips a bit in every
compiler byte of all three bodies.

## Reproduce

Cached locked dependencies, Rust 1.95.0 (59807616e 2026-04-14), edition 2021
driver, opt-level 3, ThinLTO, checked overflow, tikv-jemallocator 0.6.0 and
Tokio 1.53.1. From the repository root run

```sh
P=research/work-items/RE-012-node115-transport-abci-decode
for d in a b; do
  export CARGO_TARGET_DIR="$PWD/work/abci-decode-$d"
  RUSTFLAGS=-Csave-temps cargo +1.95.0 build --offline --locked --release --manifest-path "$P/Cargo.toml"
  python3 -B "$P/rebuild.py" --target-dir "$CARGO_TARGET_DIR"
done
cargo +1.95.0 test --offline --locked --manifest-path "$P/Cargo.toml"
python3 -B -m unittest -v tests.test_transport_abci_decode_115
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Next, 0x27005e0 is the last wrapper of this template.
