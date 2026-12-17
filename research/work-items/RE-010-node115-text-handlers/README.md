# RE-010 · Referral and display-name wrappers on node #115

Target Linux x86-64 node #115 at `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `043140db1f03cf49f10d462436a5f385ad28abb3`. These are three
complete `action-dispatch` handler FDEs from the 105-entry closure.
All target addresses are linked VAs. Analysis reads the captured ELF
as data. No private keys, target execution, network or chain activity.

## Which identity, string and timestamp reach the writer?

| Arm | Entry and exclusive end | Writer | Equal raw bytes | ELF fields |
| --- | --- | --- | --- | --- |
| 15 RegisterReferrer | 0x2c0d190..0x2c0d62b | 0x64e6a38 → 0x3c193d0 | 1125/1179 | 14 |
| 19 SetDisplayName | 0x2c08600..0x2c08ac8 | 0x2c76380 | 1159/1224 | 17 |
| 26 SetReferrer | 0x2c1b320..0x2c1b7c3 | 0x64e50b0 → 0x3c17590 | 1135/1187 | 14 |

Each arm runs the override, alias and original/effective prior-key
checks before shared admission with an empty key set and zero flag.
After successful checks, the 20-byte copy comes from the original caller.
All three compare the length at payload +16 with 101. At 101 bytes or
above, word 0x158 and the address of the string header go into the
error payload. The wrapper bypasses the writer. The logical API returns
the rejection code and does not manufacture a native pointer.

The two referral writers receive the subobject at +0x7d8 and a borrowed
string. The registration call at 0x2c0d57a also supplies two zeros.
SetReferrer copies the 12 bytes at +0x60 into an argument for the call at
0x2c1b715. SetDisplayName takes an owned copy, with separate zero-length,
allocation failure and memcpy paths before 0x2c08a0d. Writer result 0x1a2
becomes outer success tag 14. Error replies retain tag 15.

`src/action-dispatch/src/selection.rs` and `accounts.rs` pass these
arguments to the existing referral and display-name implementations.
The logical account context supplies the timestamp. The test
`text_wrappers_count_bytes_after_both_prior_key_checks` checks a restricted
alias at the same time as a 101-byte UTF-8 string, rejection with the
restriction removed, and access to a deliberately invalid 100-byte text
referent. Invalid UTF-8 is a host guard. The adjacent stateful test follows
a registration through case-sensitive referral assignment and name changes.

## Comparison and limits

`handlers.patch` extends the independently authored account-wrappers Rust
experiment with the three text handlers, timestamp projection and boundary
crate. It changes Rust source only. `boundary.rs` represents the external
referral call signatures. The local display writer, override and admission
callees are also opaque in this comparison. Only the three exported roots
receive credit. State mutation inside callees, allocator internals, imported
library implementations, remaining data and a linked node are out of scope.

`verify.py` checks the original target hash, FDE extents, closure indices,
all call and data destinations and modeled slot bindings. Each compiler
field is four bytes, with actual symbol, kind and addend in `records.json`.
The mask excludes just those 45 fields. All 3,410 remaining bytes match.
Forty-eight controls cover one changed opcode per entry and one mutation
per masked field. Each operand mutation leaves the masked comparison
unchanged and breaks the independent destination check. Import calls
are checked to their slots. No raw function identity or milestone is claimed.

`earlier.patch` reproduces an earlier three-word copy of the timestamp.
For arm 26 it gives a comparison against 100 with unsigned less-than-or-equal
instead of the target's comparison against 101 with unsigned less-than.
`earlier.hex` and `earlier.json` preserve the mismatches at offsets 801
and 803. Projecting the timestamp as a single three-word field produces
the target sequence in both fresh builds. This does not establish a
particular source-level timestamp type.

## Reproduction

Run from the repository root with Python 3.14.10, Capstone 5.0.7,
patch, Rust 1.95.0 and the locked offline dependency cache. The verifier
pins the earlier projection, auxiliary source and harness lockfile.
It compiles with overflow checks, optimization, thin LTO and 16 codegen
units, then reads the emitted ELF objects without running the probe.

```sh
e=research/work-items/RE-010-node115-text-handlers
h=research/work-items/RE-010-node115-action-dispatch-logic-byte-matches/harness
d=$PWD/work/re010-dispatch
for i in 1 2; do
  CARGO_TARGET_DIR="$d/probe-$i" CARGO_BUILD_JOBS=2 cargo +1.95.0 rustc \
    --offline --locked --release --manifest-path "$h/Cargo.toml" -p ad_val_ref -- -Csave-temps
done
PYTHONDONTWRITEBYTECODE=1 python3 "$e/verify.py" --probe "$d/probe-1" "$d/probe-2"
cargo test --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission
cargo test --offline --locked --release --manifest-path src/action-dispatch/Cargo.toml --test handler_admission
cargo clippy --offline --locked --manifest-path src/action-dispatch/Cargo.toml --test handler_admission -- -D warnings
(cd "$e" && sha256sum -c MANIFEST.sha256)
```
