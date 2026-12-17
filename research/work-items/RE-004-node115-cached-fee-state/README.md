# RE-004 · Cached user fee state · #3913

The Linux x86-64 node #115 selector at ELF VA `0x3c18260..0x3c18389`
returns a cached scale and a fifth rate word even when the trial is absent.
The existing lifecycle view derives rates from the trial and schedule and
uses unit scale for ordinary addresses. It cannot express that distinction.
The new [cache projection](../../../src/node115-fees/src/cached_state.rs)
keeps the existing lifecycle API intact.

Base revision `d8ce0b4c751bc673bdaa4c30758d6b829a297967`. The sole target is
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All observations are static. Only the reconstructed Rust tests run.

## Evidence

- Change types: non-ui
- Test results: [Offline log](validation.txt) with Rust 1.95.0, LLVM 22.1.2 and Python 3.12.3 on Linux x86-64. The commands below rebuild the comparison independently of the Cargo test profile.
- Proof of change: Previously unregistered. One complete 297-byte FDE at `0xe512d0` agrees with the full Rust function outside four ELF relocations. [Original and compiled hashes, target bytes, all differences, destinations and call candidates](records.json) and [unlinked Rust bytes](rebuilt.hex) give 282 raw equal bytes and 281/281 equal outside the fields. No relaxation or instruction substitutions.
- Runtime logs: [Two builds, single-bit corruption at every byte position and cache boundary tests](validation.txt). Each mutation must fail either the instruction comparison or destination check.

From the repository root, with the crate's checked-in Cargo.lock:

```sh
make fde-index
python3 research/work-items/RE-004-node115-cached-fee-state/verify.py
CARGO_TARGET_DIR=work/fees/cargo cargo +1.95.0 test --locked --offline --manifest-path src/node115-fees/Cargo.toml
PYTHONPATH=tests python3 -m unittest tests.test_fees_closure_115
(cd research/work-items/RE-004-node115-cached-fee-state && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c18260 --stop-address=0x3c18389 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4716f00 --stop-address=0x4716fd3 artifacts/node/115/hl-node
```

The verifier compiles the crate module twice with
`rustc +1.95.0 --edition=2021 --crate-type=lib --emit=obj -Copt-level=3 -Coverflow-checks=on`.
It reads STT_FUNC, SHT_RELA and the constant pool from the resulting objects.
Both .text extents are checked against the target unwind records, including
the lookup's separate 211-byte target extent. GNU objdump 2.42 was used
for the focused disassembly.

## Observations and interpretation

The first two 20-byte comparisons branch to the same zero path.
PC32 fields at +0x18, +0x3c and +0x44 select masks at 0x453b70,
0x455bb0 and 0x4543c0. All three 16-byte constants agree with the object.
The all-ones head is generated in a register. Both exempt addresses bypass
the map. At 0x3c182ba the tracker offset is 0xb0. The PLT32 field at
+0x65 calls 0x4716f00. All four fields have width four and addend −4.

A null pointer or a zero flag at row +0 selects the four words from tracker
+0x68, a zero fifth word and scale 1. Otherwise row +8..+0x30 supplies five
words. Row +0x70 controls copying 64 more bytes, and +0x78 supplies the
scale independently. Result +0x68 is the trial marker. Inactive payload
bytes are unspecified. The two rate groups and nonzero end marker are an
interpretation informed by the trial lifecycle. The fifth word's meaning
is unresolved.

R_X86_64_RELATIVE at 0x64e6a50 binds the selector. A byte scan found 13
FF 15 candidates including 0x2beb0eb, 0x54c2c2b and 0x54c464b in the
three volume folds. This scan does not establish a complete call graph.
The target lookup has a singleton path, key at +0xe8 and 256-byte rows,
then a hashed index path for larger maps. The local HashMap implements
the lookup contract only. Its helper, data layout and unwind identity
remain open. Recover the indexed lookup and its hash/probe helpers next.

The closure dossier lists 17 location FDEs and 15 tracker FDEs, 32 unique
ranges totaling 57,013 bytes. Together with 0x36e1b10 this accounts for
two selected bodies (410 bytes). No complete ownership census, gate
change or whole-ELF equivalence is claimed.
