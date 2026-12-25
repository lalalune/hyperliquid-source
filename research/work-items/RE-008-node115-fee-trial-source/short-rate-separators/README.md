# RE-004 #3913 fee trial short decimal admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7f21f18d2f99514a8d8d5c84635931ecb883bada. Component fees.
The scope extends the parent RE-008 action evidence for input strings of
1 through 17 bytes in src/node115-fee-trial/lib.rs and tests/contract.rs.

## Evidence

Change types: non-ui

Proof of change: On the base parser the two new contract tests fail.
The first field .5 previously stopped the action with UnsupportedString.
It now reaches the fourth-field length status 0x158, template mismatch
0x14a or successful 0x1a2 caller and affiliate writes depending on inputs.
The discount halves positive rates and leaves the negative rate unchanged.

Runtime logs: before.txt and after.txt contain offline Rust output with VM
path prefixes removed. branches.txt records ELF VAs and bytes from 19 FDEs
including the caller (only its indirect call is printed). The parent verifier
checks the action at 0x3c18390, four-string converter at 0x36a5540 and
conversion helpers. At 0x4309a0f the RIP-relative call uses RELATIVE slot
0x64e95c0 targeting 0x5c44210. The unsigned length comparison at 0x5c44214
selects the short path below 18 including sign and punctuation.

Observed edges and inferred grammar follow.

* Dot at entry calls 0x5c42380, also used after plus. Minus-dot calls
  0x5c423d0. Both require a next byte with unsigned byte minus 48 below
  ten for the selected path. They enter 0x5c42870 or 0x5c42540 with
  zero coefficient and scale, just as after a single integer zero.
* After integer digits the 0x5f comparisons at 0x5c43ae0 and 0x5c439d0
  lead to 0x5c43870 and 0x5c43910. Each retains RCX, resumes digit
  folding, accepts a point, loops on another underscore or finishes at EOF.
* After a point following integer digits or after fractional digits,
  0x5c43c40 and 0x5c43b00 select 0x5c437f0 and 0x5c43650. These carry
  RCX and R8B unchanged across separators. The fold resumes with prior
  scale plus remaining length plus one and corrects at the next separator.
  Scale is at most 16, so reduction modulo 29 is inert. The negative
  finish sets bit 31 only for nonzero coefficient. At most 17 digits
  fit in u64. Existing quotient and binary64 rounding code is unchanged.

Test results: 6 passed and 2 failed before, 8 passed in each build after,
including parent decimal and state fixtures. Signed zeros, adjacent,
repeated and trailing separators, missing digits, duplicate points and the
17/18 boundary are covered. Each of 19 semantic checks also rejected an
in-memory last-byte bit flip after digest verification.

## Reproduce

From repository root with Python 3, Capstone 5.0.7 and rustc 1.95.0
(full compiler in after.txt), using the existing locked local dependency.

~~~sh
p=research/work-items/RE-008-node115-fee-trial-source
d=$p/short-rate-separators
python3 "$p/verify.py" | diff - "$p/verification.json"
python3 "$d/replay.py" | diff - "$d/branches.txt"
cd src/node115-fee-trial
cargo test --offline --locked
cargo test --offline --locked --release
cargo fmt -- --check
cargo clippy --offline --locked --all-targets -- -D warnings
~~~

For before.txt use the updated contract.rs with base lib.rs and run
`cargo test --offline --locked --manifest-path src/node115-fee-trial/Cargo.toml --test contract`
at root. Static target only. No native execution, compiler byte comparison,
masks, new registrations or gate request. Unsupported forms may reach
other native paths. Next trace the 18-byte parser split and overflow route.
