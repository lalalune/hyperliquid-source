# RE-001 #3906 | Foundation 35 | Independent Rust powi match on #115

Linux x86-64 hl-node SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static offline comparison only. MIT project source at
`src/node115-f64-powi-leaf/lib.rs` is the sole unit, no_std with core
arithmetic and no Cargo dependencies. No compiler-builtins source was used.

## Observations

The original project loop from a8a597a5cd2e3aaf821bf7a9f781c8ba301a7277
emits 74 bytes with a second counter register and a test of bit 1.
Keeping the initial copy in the loop lets rustc 1.95.0 emit the target's
single EAX shift and bit 0 test. The verifier builds both with
`rustc +1.95.0 --edition=2024 --crate-type=lib -O -Clink-dead-code --emit=obj`
to retain the public function as standalone code. GNU ld places the new
object's own .text and .rodata at their measured VAs. Both R_X86_64_PC32
references (+25 and +57, addend -4) resolve to the object's 1.0 at
0x4592b0. All 70 bytes including padding and displacements match without
masking. The separate eight-byte literal matches too.

The common zR CIE specifies signed PC-relative 32-bit FDE starts. Direct
.eh_frame decoding agrees with index 135300, [0x63f0080,0x63f00c6).
All jumps stay within the decoded instructions, with two returns and no calls.
In caller FDE [0x5c44b40,0x5c44ddd), the entry extracts bits 16..23 of
[rdi] into EBP. The spill at 0x5c44ccf and reload at 0x5c44d95 pass
the field through [rsp+0x24] to EDI. XMM0 loads 10.0 from 0x4593e8.
The indirect call at 0x5c44d99 uses slot 0x64e7460 whose RELATIVE
addend is the leaf entry. The result multiplies a sum and later divides
the intervening call's result.

## Interpretation and limits

This suggests decimal scaling. At the extracted byte maximum 255, seven
successive squares and seven accumulator multiplies give a result two
ULPs above a single rounding of the exact integer. This challenges rounding
order at the leaf only. Earlier caller branches may exclude that value.
The ±308 and ±309 checks are outside the byte domain and distinguish
late reciprocal overflow from an early reciprocal. No claim about all
caller paths, source ABI, original compiler flags, NaN payload guarantees,
linked node or runtime equivalence. Catalogue entry node115-std-63f0080
already covers this interval as Rust __powidf2. This independent project
match adds zero distinct coverage bytes. No gate or registration requested.

## Evidence

From the repository root with the baseline commit available, run

```sh
d=research/work-items/RE-001-node115-part-foundation-35-proof
python3 "$d/verify.py" > work/35-replay.txt
diff -u "$d/offline.txt" work/35-replay.txt
(cd "$d" && sha256sum -c MANIFEST.sha256)
for mode in '' --release; do
  cargo +1.95.0 test --offline --locked -j2 --target-dir work/35cargo --manifest-path src/node115-f64-powi-leaf/Cargo.toml $mode
done
```

offline.txt retains raw object bytes, linked output, decoded instructions,
versions and rejection of in-memory flips to the target loop immediate,
second RIP displacement and compiled literal. tests.txt contains both
Cargo runs. Only project tests execute. The capture is read as data.
