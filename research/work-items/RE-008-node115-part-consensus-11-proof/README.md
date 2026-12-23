# RE-008 #3926 consensus timer rejection formatting on #115

Linux x86-64 node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `d3234f7d7819d7d40036faeca0779479bb05edbd`. All addresses are ELF VAs.

What does the timer's error argument render? The sole library unit in
`src/node115-consensus-timer-conversion` converts binary64 with integer
rounding and carry helpers. It uses core with no Cargo dependencies. Its
two rejection variants lacked Display (see base.log). The new no_std
implementation formats them without changing conversion or panicking.

## Observations

[offline.log](offline.log) records selected disassembly, full body hashes,
object differences and probe output. The verifier reads the PC-relative
start and range fields from both indexed .eh_frame entries and decodes
the complete 604 and 50 byte ranges. The timer clears r15d before
ucomisd. The ordered negative edge at 0x4eca5e7 goes straight to the
byte store at 0x4eca7dd. The upper exponent path through 0x4eca731
takes jae for E >= 0x43f and sets r15b to one first. Unordered NaNs
take that second path under ordinary masked floating point exceptions.

The store's address and the value loaded via 0x64e13a8 form the pair at
rsp+0x10 passed in RSI to the call through 0x64df6b8. The LEA at
0x4eca7f8 computes 0x4eca7ff - 0x4a8efa8 = 0x43b857 (rodata c0 00).
This corrects the 0x1fdb857 lead in the RE-001 timer conversion packet.
The formatter slot resolves to 0x1689370. Flag one selects 72 bytes
at 0x479122. Flag zero selects 59 at 0x4790e7. Both tails use
0x64df720. The catalogue's node115-std-167fa70 identifies the resolved
1065-byte body as Formatter::pad and the verifier checks its hash.

## Interpretation and comparison

The pair is consistent with a single Display argument to panic_fmt.
The verifier compares the actual literals, lengths, branches and helper
binding. The optimized Rust object matches 34/50 bytes raw. Only PC32
at +11/+32 and GOTPCREL at +25/+46 differ (decimal offsets, four bytes
each). Applying S+A-P with the observed literal addresses and GOT slot
at the target layout yields 50/50. No target instruction bytes are used
to construct the object. A one-bit literal corruption and a separately
compiled write_str variant both fail despite matching instruction shapes.
The probe checks eight inputs including signed zero, the preceding
representable value below 2^64, the limit and signed NaNs. Width and
precision are helper checks, not observed timer options.

## Evidence

Change types: non-ui

Test results: [tests.log](tests.log) and [offline.log](offline.log).
Run from the repository root with the tool versions printed in offline.log.

```sh
p=research/work-items/RE-008-node115-part-consensus-11-proof
d=src/node115-consensus-timer-conversion
mkdir -p work/c11
make doctor
make verify
cargo +1.95.0 fmt --check --manifest-path $d/Cargo.toml
cargo +1.95.0 test --locked --offline -j2 --manifest-path $d/Cargo.toml
python3 $p/verify.py >work/c11/replay
cmp work/c11/replay $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

Proof of change: reproduce the expected E0277 on the base using the same probe.

```sh
git show d3234f7d7819d7d40036faeca0779479bb05edbd:$d/src/lib.rs >work/c11/base.rs
rustc +1.95.0 --crate-name=timer --crate-type=lib --edition=2024 -O work/c11/base.rs -o work/c11/libtimer.rlib
rustc +1.95.0 --edition=2024 $p/probe.rs --extern timer=work/c11/libtimer.rlib -o work/c11/base-probe
```

No additional registered bytes. node115-std-1689370 and the timer
constructor already have catalogue entries. This independently checks
the binding and adds the missing behavior to the assigned crate.
No captured execution, panic runtime, unwinding, allocation, timer firing,
whole-ELF or gate claim. The next integration question is how the timer
owner handles the allocated payload during cleanup.
