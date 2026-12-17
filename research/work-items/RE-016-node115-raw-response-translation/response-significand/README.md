# RE-011 #3922 Fractional and overlong response numbers

Component evm-rpc, Linux x86-64 #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base 97f5a0d0adf24d79bd9695e5a98c977d10217cd1.
Independent Rust in src/node115-raw-response-translation/collect.rs.

## Reproduce

Linux x86-64 from root, versions in offline.log. Only rebuilt code runs.
Use the same probe with the base collector to reproduce baseline.txt
(cases line before the mismatch assertion). The replay imports the
sibling response-exponents static checks and uses its Rust probe.

```sh
s=src/node115-raw-response-translation
d=research/work-items/RE-016-node115-raw-response-translation
python3 -Bu $d/response-significand/check.py
for opt in '' --release; do cargo test --offline --locked --manifest-path $s/Cargo.toml $opt -q; done
cargo clippy --offline --locked --all-targets --manifest-path $s/Cargo.toml -- -D warnings
rustc -V
readelf --version
sha256sum artifacts/node/115/hl-node $s/{Cargo.lock,collect.rs}
for a in response-exponents response-array-collector response-object-collector response-value-scalars; do python3 -Bu $d/$a/check.py; done
make verify catalogue-check
```

## Evidence

Change types: non-ui

Proof of change: The call at ELF VA 0x170012c through 0x64e1340
resolves to 0x5c51b90. Its unrolled loop retains rcx and counts excess
integer digits into r8d. A point calls 0x5c50e60, which retries the
multiply-add against that retained prefix. This is significant when
the prefix equals floor(u64::MAX/10) and a new digit is at most 5.
Both this path and 0x16ffdb9 require a fractional digit (EOF 5,
non-digit 13 without consuming it). Only accepted digits decrement
scale. Both overflow paths resolve via 0x64e1338 to 0x5c52460,
which skips excess digits with no rounding increment. E/e then
calls 0x5c515f0. Rust shares the exponent implementation.

Runtime logs: offline.log contains focused instructions, indexed FDE
hashes, relocations, samples and mutation checks. The comparator
uses whole string prefix ordering independently of checked Rust
arithmetic. It also compares the two target exponent FDEs at
0x1700420 and 0x5c515f0 over all 648 bytes each. Identical instructions
span 554 bytes. Nine disp32 operands resolve to shared VAs. Three
panic-path LEAs reference different data and two rel32 error calls
target 0x17009c0 versus 0x5c52670. These differences are explicitly
checked and remain open. Capstone reports disp_size 2 at 0x170053a,
so the probe checks four trailing bytes against the decoded displacement.
Four separate instruction mutations are rejected.

Test results: 13,390/13,390 static comparisons passed from zero on
base, plus 13,082 exponent, 3,745 array, 2,451 object and 8,950 scalar
regressions. 21 tests per profile and Clippy passed. make verify
passed. catalogue-check reported stale root README.md at this base,
outside this change.

No source binary identity, registry entry or gate proposed. Counts
outside signed 32-bit scale tracking stop at BeforeFloat. Panic behavior,
error formatting and runtime equivalence remain open. Next resolve the
alternative selectors at 0x175140e and 0x1751436.
