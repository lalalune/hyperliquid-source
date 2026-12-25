# RE-004 #3908 · assets · three checked debits at end block

Base and reference revision `f9da05f51bbdb6ffc24375b003743eac78660f8a`.
Linux x86-64 #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All addresses below are linked ELF VAs, ranges half open. Independent MIT work.

## Question and change

What does the caller publish when one of three subtractions borrows, or
an earlier sum overflows? The base catalogue already registers the 49-byte
leaf as node115-fp-sub256-borrow-2ccdd80. No window intersects the 3705-byte
caller. The seed list is empty. RE-001-node115-sub256-borrow establishes
the leaf and branches but leaves their joint result open. The exchange
end_block.rs consumer contracts the producer. The assigned crate's lib.rs
implements only the subtract-and-copy operation, with three unit tests
and tests/vectors.rs checking 289 examples. Cargo.toml and Cargo.lock
supply no third-party dependencies.

Added residual.rs and a lib.rs export in src/node115-sub256-borrow.
The no_std implementation uses core carrying_add and the existing subtract.
probe.rs drives that public operation from fixed-width records. verify.py
checks the two actual unwind records, decodes and evaluates the selected
instructions statically, and compares rebuilt Rust. offline.log records
the disassembly, compiler output and differential checks. rust.log retains
Cargo test stdout with blank lines removed. MANIFEST.sha256 covers this packet.

## Observations

The indexed FDEs at 0x118deec and 0xd8b2b8 have PC-relative signed 32-bit
start fields and ranges resolving to 0x2c70160..0x2c70fd9 and
0x2ccdd80..0x2ccddb1. The verifier checks the CIE back references and
encoding prefixes, decodes both complete ranges with Capstone x86-64
Intel syntax, and selects 0x2c70c1b..0x2c70cc6 and 0x2c70d85..0x2c70f02
plus the leaf. It uses the frame pointer value already loaded at 0x2c70c16
as a distinct destination base. See offline.log for instruction bytes.

* From low limb to high, A comes from RSP offsets 140,138,130,128
  and B from 120,118,110,108 (all offsets hex). ADD/ADC folds R13
  into A. Carry falls through 0x2c70c4a to clear EAX at 0x2c70c50.
* The next sum precomputes the top limb with LEA. ADC adds the carry
  from the low three limbs. SETB saves that overflow in R9B. A separate
  ADD checks the original two high limbs. Either JB at 0x2c70db6 or
  JNE at 0x2c70dbf goes to 0x2c70c52 with EAX already zero.
* Direct calls at 0x2c70e23, 0x2c70e87 and 0x2c70eca all resolve to
  0x2ccdd80. The left buffers at +240,+280,+2a0 receive the sum and
  then the preceding copies. The right operands are zero-extended
  [+100], zero-extended R12, then all 32 bytes at +170. SUB/SBB
  updates the left buffer. MOVUPS copies to +20 and SETB writes +40.
  Each nonzero test goes to 0x2c70c50. Only the final fallthrough
  populates +260..+280 and sets EAX to one.
* At the join RAX is stored at RBP+0. The two vector stores to
  RBP+8 and +18 happen even for tag zero. No zeroing of that payload
  is established on failure.

## Interpretation and checks

The projection returns Some(A + R13 + B - [+100] - R12 - [+170])
only if every unsigned 256-bit intermediate fits. None represents the zero
tag and ignores inactive bytes. A later debit cannot repair an overflow.
The probe serializes None with zero filler for transport. The static
model seeds the inactive payload with FF, follows actual branch operands
and uses only the tag on failure. LEA wraps at 64 bits before ADC.
The verifier also checks the tag and active payload against unbounded
integer arithmetic for every row. Inputs assume valid disjoint storage.

Ten named-by-index cases in verify.py exercise zero, first overflow,
high-limb overflow, low carry into a full top limb, each successive
borrow, exact exhaustion, a three-limb borrow chain and maximum.
Together with 256 deterministic samples they reach all 98 selected
instructions and six rejection branches. All 266 agree, including 85
valid results. Flipping bit 255 of the last debit changes valid zero
to third-borrow failure. A corrupted FDE extent is separately rejected.

The optimized Rust object has 260 bytes for checked_residual and 127
for standalone subtract, no CALLs or text relocations and two
R_X86_64_PC32 (.eh_frame type 2) references. Full hex and relocation
fields are logged. Standalone subtract agrees at only 3/49 aligned
positions with 78 extra bytes. No masks or placement adjustments.
The caller projection has different arguments and omits other fields,
so there is no whole-function byte candidate or added registered coverage.
The comparison does not establish original types, units, input provenance,
failure payload meaning, other caller paths, unwind equivalence or whole
ELF identity. Next trace the +170 producer through the two 0x15511c0 calls.

## Offline replay from repository root

```sh
P=research/work-items/RE-004-node115-part-assets-16-proof
mkdir -p work/assets16
make doctor >work/assets16/resume-doctor 2>&1
make verify >work/assets16/resume-verify 2>&1
cargo +1.95.0 test --manifest-path src/node115-sub256-borrow/Cargo.toml --locked --offline -j2 --target-dir work/assets16/target -- --test-threads=1
python3 research/work-items/RE-001-node115-sub256-borrow/verify.py
rustfmt +1.95.0 --edition 2021 --check src/node115-sub256-borrow/lib.rs "$P/probe.rs"
python3 "$P/verify.py" >work/assets16/replay.log
cmp "$P/offline.log" work/assets16/replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. On replay make verify exited 2 after
binary and import checks at verify_packets.py with
`Packet file digest mismatch: src/node115-agent-erase-state/nonce.rs`.
The affected file is unchanged from HEAD. Local checks above are independent. No captured execution or full suite.
