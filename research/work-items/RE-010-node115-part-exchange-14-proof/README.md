# RE-010 #3919 · Unqualified token resolution through spot submit

Exchange, worker part-exchange-14. Linux x86-64 node #115 only, ELF
`artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Independent MIT Rust and
offline analysis. Change types: non-ui.

## Proof of change

Previously the dependency-free Rust API stopped at the first allocation.
[RE-001](../RE-001-node115-outcome-token-symbol-resolution/README.md)
mapped the later branches with supplied metadata outcomes. This change
connects the existing byte parser to a Rust snapshot lookup and compares
its query and final result with instructions from both actual metadata
helpers for zero and one entry. No helper hit, miss or token ID result is
injected into the instruction model.

The only crate changes are Cargo.toml and resolver.rs in
`src/node115-symbol-prefix`. Cargo builds the new API and reexports the
old API from the unchanged digest-sealed lib.rs. The input-only prefix
driver and existing adversarial tests retain their original scope.
No dependencies added. The packet probe supplies only raw inputs and
optional rows to the real library. Its two output columns are requested
key and result, with a dash for absence.

## Observations

* The [spot-submit](../RE-010-i3924-spot-submit/README.md) FDE at
  0x2c00460 has 849/893 bytes equal to its archived Rust object. The
  44 differing bytes exactly fill its eleven recorded four-byte fields.
  The field at +101 belongs to the call through 0x64e50f8. RELATIVE
  resolves it to 0x46dbba0. Replay starts the caller at 0x2c004b3 with
  the input, length and synthetic state, takes the +0x90 argument,
  then bridges the selected unqualified frame at 0x46dbd05. After RET,
  replay resumes at 0x2c004c9. AL bit zero clear branches to 0x2c00616,
  otherwise R12 receives RDX.
* The formatted suffix must match the original length and bytes.
  0x46dbf8a onward computes quotient and remainder by ten. Remainders
  above one reject before lookup. The two valid paths leave offsets
  zero and 32. The book argument plus 0x48 is shared by the direct
  [presence check](../RE-007-node115-risk-indexmap-lookups/README.md)
  at 0x46dbfcf and the [row read](../RE-007-node115-risk-indexmap-get-or-err/README.md)
  via 0x64e69e0 at 0x46dc062. Both receive the same quotient.
* For a singleton, both helpers compare the key at entry +0x98.
  The first returns word 0xfc on absence and 0x1a2 on presence.
  The second supplies the entry base on success. The resolver then
  loads entry +0x18 or +0x38. Changing only key 1 to 0 for
  `outcomeToken11` with fields 42 and 91 changes result 91 to absent.
  Corrupting the spelling to `outcomeToken011` suppresses the query.
  Current catalogue raw differences for the registered helpers are
  6/133 and 10/191 bytes respectively, inside 8 and 12 relocation bytes.
* The verifier decodes complete PC-relative FDE spans from .eh_frame
  via .eh_frame_hdr, checks direct jump destinations and validates
  instruction lengths on replay. It reuses the repository's
  [prefix CPU extension and corpus](../RE-001-symbol-prefix-115/native.py),
  elfview.py and tools/decimal_scaled_u64.py. Visited instruction bytes
  are 885/1292, 80/133 and 86/191 for resolver, presence and read.
  These are static paths, with no new byte registration or gate claim.

## Inferences and limits

The API assumes a stable snapshot and collapses two consistent reads
into one FnOnce returning a pair in side order. Field meanings and
Rust types are inferred. No qualified split, multi-entry hash search,
concurrent mutation, inconsistent second read, original ABI, allocation
failure, unwind or cleanup behavior is claimed. Successful allocation,
copy, byte comparison, free and normally returning error cleanup are
modeled. Synthetic stack padding uses 0xa5 so vector copies of inactive
error bytes can preserve the leading tag. An initial unknown-padding
trial stopped at 0x46dc049 because the interpreter lost the entire
partially known vector. The selected lane and frame are assumptions.
The archived caller comparison reuses its original build. No captured
code runs. No raw identity is proposed for the new Rust abstraction.

## Test results and runtime logs

From the repository root, Linux AMD64, rustc 1.95.0, Capstone 5.0.7,
pyelftools 0.32. Baseline make doctor and make verify passed. Doctor
reports that full rebuild evidence remains missing. Local PR review
and submission only through Boat. Public PR counts were unavailable
offline. Integration owns full-suite checks.

```sh
make doctor
make verify
s=src/node115-symbol-prefix
p=research/work-items/RE-010-node115-part-exchange-14-proof
cargo +1.95.0 test --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/part14
cargo +1.95.0 test --release --offline --locked -j2 --manifest-path $s/Cargo.toml --target-dir work/part14
python3 -B -m unittest discover -s tests -p test_node115_symbol_prefix.py
python3 -B $p/verify.py >work/replay14.log
cmp work/replay14.log $p/offline.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Eight Rust tests passed in each profile and seven Python tests passed.
[offline.log](offline.log) preserves disassembly, xrefs, original Rust
object code hex and every ELF RELA offset, numeric kind, symbol and
addend for probe, observe and decimal_bytes. Probe calls both library
functions and bcmp. The slice bounds failure path is retained.
verify.py builds with rustc -O, overflow checks and one codegen unit.
The 4,400 comparisons include the sealed stimuli, all ten remainders,
the highest u64 quotient, overflowing inputs, varied payloads and
single-bit key mutations. All agree, including 92 misses and 24 hits.
A separately compiled always-side-zero mutation fails 12 comparisons.
