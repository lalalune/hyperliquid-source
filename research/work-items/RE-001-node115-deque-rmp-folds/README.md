# RE-001 #3929 · VecDeque folds inside MessagePack collection

Static Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 2de79fe31a. Allocation foundation, dependency rust-alloc. No gate change.

## Observations

Which iterator consumes the two slices in blank-attribution residual ledger
rows 98130–98134? These are the complete .text FDEs in ELF VA coordinates.
File offsets in this range are VA minus 0x1000. The table gives direct
call sites into each fold, then destinations of its six calls in address
order as A,A,A,B,A,B. The two slices have the same stride.

| Half-open VA range | Call sites | Stride | A | B | Raw equal | Outside relocations |
|---|---|---:|---|---|---:|---:|
| 0x4ff1c10..0x4ff1e7e | 0x52aca95 | 192 | 0x5af7240 | 0x5af6ea0 | 596 | 590/590 |
| 0x4ff1e80..0x4ff20d5 | 0x52bd89f, 0x52f90d3 | 8 | 0x57cfd20 | 0x57cfd20 | 571 | 565/565 |
| 0x4ff20e0..0x4ff2335 | 0x5292f9f, 0x52dcbbf, 0x52ea9ef, 0x52fd073 | 8 | 0x57d00b0 | 0x57cfd20 | 571 | 565/565 |
| 0x4ff2340..0x4ff259e | 0x52bc851 | 32 | 0x5191730 | 0x5191730 | 580 | 574/574 |
| 0x4ff25a0..0x4ff27fe | 0x52bca51 | 32 | 0x5191920 | 0x5191730 | 580 | 574/574 |

Example at 0x4ff2340. The first cursor/end are loaded from RSI and
RSI+8. At 0x4ff2393..0x4ff239a the cursor advances 32 bytes before
the call at 0x4ff23a2. The second pair comes from +16 and +24 at
0x4ff23ba. A compound with first word 0x8000000000000000 supplies
the writer at +40. The alternate path at 0x4ff2460 passes the compound
base, checks success 0x8000000000000004, then checks the u32 count
at +32 against 0xffffffff before increment. All five have a Location
at 0x64a46c8 pointing to rmp-serde/src/encode.rs line 525 column 17
and an indirect overflow call at GOT 0x64df520 resolving to 0x1681da0.
The vendored source at that line increments elem_count.

The 192-byte writer 0x5af7240 reads the token at +32 and passes
+128, +148, +0, +168 and +40 for system_address, contract, wei,
user and send_to_evm_data respectively. See also
RE-011-i3918-evm-l1-to-evm-erc20-serializers-115. The two uint destinations
are registered write_uint instances. RE-015-rmp-vecdeque-u64-115
previously described the two 556-byte callers and their chain writers.
For the 32-byte case 0x5191920 loads the keys at 0x91e568 and 0x91e540
(t and k), passing +16 at 0x51919b6 and the base at 0x5191a0d.
The owned sibling is identified by RE-002-node115-trading-state-encoders.

## Inference and comparison

Rust v0 symbols identify alloc's VecDeque Iter::try_fold over a
try_for_each closure from rmp-serde collect_seq. The probe forces five
instances with owned Vec or borrowed fallible buffer writers. The u64,
PriorityDequeEntry and transfer names are representative types. The
nested time, quantity, destination and writer implementations are
stand-ins. Only the folds are compared for credit.

bodies.bin concatenates unplaced compiler outputs. census.json retains
the target bytes, hashes, demangled symbols, source caller, caller
instruction bytes, relocation fields and destinations, and CIE/CFA
data. There are five distinct symbols and disjoint FDEs, three distinct
unlinked byte strings. Both writer pairs have equal unlinked bytes but
different bindings at calls 0, 1, 2 and 4. Swapping either pair fails
the symbol-to-destination test. No additional copy is claimed.
Zero raw-equal, five relocation-qualified, zero unmatched among these
five. 2,898 of 3,028 bytes equal raw, 2,868 of 2,868 outside compiler
relocations. Only the four bytes of each ELF RELA field are masked,
six PLT32, one PC32 Location and one GOTPCREL per body, all addends
-4. The location's source path prefix and version suffix differ.
Each stable byte and each destination has a one-bit rejection control.
All five unwind comparisons agree with no LSDA. Shortening a range
by one is rejected.

## Reproduce

Run from repository root with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7, GNU c++filt 2.42 and cached locked
dependencies. The probe uses the repository's serde 1.0.229,
rmp-serde 1.3.0 and rmp 0.8.15. No node or visor execution.

```sh
p=research/work-items/RE-001-node115-deque-rmp-folds
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py" work/deque-rmp-replay --build
cargo +1.95.0 test -j2 --offline --locked --manifest-path "$p/probe/Cargo.toml" --target-dir work/deque-rmp-replay/test
python3 "$p/register.py"
python3 -m pytest -q tests/test_register_census_delta.py tests/test_byte_window_overlaps.py
```

Use a fresh build root. Two clean cargo rustc --offline --locked -j2
--release builds with RUSTFLAGS="-Csave-temps -Csymbol-mangling-version=v0"
and final-crate -Ccodegen-units=2 reproduce the same comparisons. Release
uses opt-level 3, ThinLTO and overflow checks. The 16-unit control gives
574, 619, 619, 574, 574 bytes respectively. Unit count is a probe
choice. An earlier transfer layout was 184 bytes and a 192-byte
default layout put wei at +96. The test checks the explicit offsets
and exercises an empty and a wrapped u64 deque. For initial generation
use --write with census.py and --register with register.py, then make
catalogue. The latter two commands change the registry and generated files.

## Limits

None of the six element callees matches this probe in extent. The
census records all six target and source lengths and hashes. Outer
collect_seq callers also differ. No credit for those bodies, full
paths, placement, any vtables, transitive helpers or ELF identity.
The next question is whether the 318-byte writer at 0x5191920 can be
reproduced with the Time and PriorityKey writers separately outlined.
