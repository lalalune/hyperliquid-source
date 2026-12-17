# RE-001 #3906 · Foundation 43 · #115 source cursor

Linux AMD64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference checkout `bba22bb63cb4b1e39516eee1911ce640fd55de4a`.
The exact tested lib.rs digest is in offline.txt. The only library unit in
src/node115-reverse-word256 is no_std lib.rs with core and no Cargo dependencies.
Its fixed-word API previously had no cursor output. The earlier
RE-001-node115-reverse-word256 packet already described the pointer store.

## Observations

The index row at 0x4332f70 agrees with the raw CIE encoding and FDE range
checked here. offline.txt contains all 26 instructions and both relative data
references. The unsigned ja at 0x4332f7a branches directly to mov al,0x2d
and ret when the count at +0x30 exceeds 1023, bypassing even the +0x118 load.
Fallthrough increments count, stores four swapped qwords to the slot based
at +0x28, then adds 32 to RCX and stores it back at +0x118 before returning
zero. Neither path calls out. Neither relocation establishes a caller.

## Interpretation and limits

append_from_cursor represents +0x118 by the start of a borrowed slice and
reuses append_reversed_word. Remaining length is derived bookkeeping.
None for a short readable slice with space available is a Rust guard only.
The binary assumes readable input on success. Valid disjoint buffers and
nonwrapping addresses are assumed. No ABI, dispatch, invalid pointer behavior
or compiler identity for this crate is claimed. The catalogue already credits
node115-revm-w18-4332f70 (EVM published rebuild, 98/98 raw). No additional
registration, normalization, gate or coverage delta is requested.

## Evidence

Change types: non-ui

Test results: Linux x86-64, Python 3.12.3, Capstone 5.0.7, pyelftools 0.32,
rustc 1.95.0 (59807616e). Five release tests passed (tests.txt).
From the repository root run

```sh
d=research/work-items/RE-001-node115-part-foundation-43-proof
export CARGO_BUILD_JOBS=2 CARGO_TARGET_DIR="$PWD/work/target43"
make doctor
make verify
cargo +1.95.0 test --offline --locked --release --manifest-path src/node115-reverse-word256/Cargo.toml
python3 "$d/verify.py" > work/replay43
diff -u "$d/offline.txt" work/replay43
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Proof of change: verify.py compiles lib.rs and probe.rs offline and compares
their output with a static translation of the pinned CFG using decoded
immediates and lane offsets. For source bytes 1 through 65 it checks every
slot byte, status, count, pointer delta and remaining length for counts
0 through 1025, 2^63 and u64::MAX. Changing the instruction immediate
at 0x4332fc4 in a private copy from 32 to 31 survives decoding but fails
the differential at count zero. The Rust test also advances twice from
1022 then checks capacity priority and a short tail. No capture execution.
