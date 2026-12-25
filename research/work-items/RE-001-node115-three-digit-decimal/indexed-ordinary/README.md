# RE-001 #3906 Foundation indexed ordinary replacement

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base a37b6668ebe2a2a0aa8883a0d26d0005ddebd19d stopped at the dispatch.
Independent src/node115-three-digit-decimal/lib.rs
f74612a631b886fe9138e010d30daa5cf6008b6b45adc10aa07fc4b7d001a16b
connects the raw split, static name, value copy and input release.
Cargo.lock unchanged.

## Reproduce

Repository root on Linux x86-64, Python 3.12.3 with Capstone 5.0.7,
Rust and GNU binutils versions in raw.txt. Only reconstructed code runs.

    d=research/work-items/RE-001-node115-three-digit-decimal
    for s in "$d"/*/replay.sh; do
        bash "$s" >work/current.txt && diff -u "${s%/*}/raw.txt" work/current.txt || exit 1
    done
    cargo test --offline --locked --release --manifest-path src/node115-three-digit-decimal/Cargo.toml

## Evidence

Linked ELF VAs in raw.txt, text file offsets subtract 0x1000 per LOAD
records in index-lookup. The sibling Capstone path walk with an extra
r8 assertion proves all 47 ordinary rows reach 177bace with a zero
first word. Selector zero from indexed-value leads through 177bd0b
and signed table entry 48618c to 1797e41. Thus 17980af reads the ID
at +8 without the clone call. Bytes 9..31 come from scratch and have
no defined content here. The projection retains caller filler for them.

17980d2 checks length, 17980fd admits TAB and bytes above 31 except
DEL. Invalid input writes error 7 and tag 8, skipping the null name
release. Empty uses 6403fc0 and data token 1. Nonempty copies via
64df508, selects table by pointer parity and sets owner bit zero to
one. 17981c2 commits the new record with tag zero, even for row 16
whose old value was nonempty. Both exits call slot +32 of 6404170
(raw-split), resolved to 161cf00. Its locked decrement takes 161cf34
because split left at least two references in this isolated model.

## Results and limitations

check.rs uses row IDs, comparison immediates, empty table and relocated
tables extracted from #115. All 96,632 cases passed across 47 rows,
two prefix forms, two ownership modes, two allocation parities and
257 payloads. Five excluded routes retained input and output. Changes
to TAB, empty table and even table each failed. No dynamic name,
encoded string, concurrent owner changes, allocation failure, unwind,
compiled comparison, normalization, registration or gate claimed.
Next check indexed status errors against the inline decimal path.
