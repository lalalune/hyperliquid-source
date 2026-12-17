# RE-012 #3927 — When does the monitor replace its active index?

Node-runtime, Linux x86-64 node #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Test base cf33dc5d85fcd344b794b6f4ab36408e9b50d2f4 includes the quorum
decision from ea8ed04c9c6dfbff1ba4784872aba52e4f732e1e. Rechecked on
9a03b14d4fb9463da642058cdeedea2d302adc89 with unchanged node-runtime.

## Evidence

Selected ELF VAs in static.log. At 0x5a35f64 the monitor saves pointers
to input +17 (kind) and +8 (active) at rsp+0x78 and rsp+0x420. The
active value at 0x5a3663c supplies the scan floor. See ../quorum for
the first-match and deadline branches.

* Empty or exhausted scans take 0x5a37cd8, attach the 50 bytes at
  0x93ae61 and jump via 0x5a369d9 to 0x5a369dc. Both denials set BPL
  at 0x5a38b68 and reach that same block via 0x5a38230. The urgent
  diagnostic uses 0x4482cd and calls through 0x64e0b18 at 0x5a36a8a.
  It drops the error and continues at 0x5a36a9a without a save.
* Quorum or social success clears EBP and restores the selected index
  to R15. At 0x5a3832a it moves to rsp+0x2b8. The clock and warning
  formatting precede publication. The warning at 0x43b078 includes
  active_index and new_active_index, so seeing it cannot confirm a save.
* On normal continuation 0x5a3864c reloads the saved u64. The backwards
  fill uses a 20-byte buffer and the 00 through 99 table at 0x46ea12.
  For n >= 1000 the high multiply and shift compute n / 10000
  (0x346dc5d63886594b times 10000 equals 2^75 + 432, so the quotient
  error before flooring is less than 1/10000 for every u64). The low
  four digits use two pairs. The loop repeats above 9999999. The
  remaining 0..999 uses a pair above 9 and a leading digit if needed,
  explicitly retaining zero at 0x5a38703. The copy length is 20 minus
  the cursor. There is no terminator, line break or sign in the span.
* At 0x5a38772 the kind selects the local directory through 0x5a69c10
  (see RE-012-node115-node-time-lock-directory). Programs 0x44f615
  and 0x433785 format home, /hyperliquid_data/, the selected directory
  and /active. At 0x5a387e5 RDI/RSI hold digits and length, RDX/RCX
  hold path and length. R8 points to 0x64b8860, relocated to the
  node/src/visor_time_lock.rs location at line 122 column 39.
  Slot 0x64e09e8 resolves to 0x15024a0. Its buffer handoff through
  0x64e09f8 and later destination handoff through 0x64e0a00 agree
  with RE-009-abci-state-export-115 and RE-017-node115-evm-marker-writer.
* R12 preserves the full return across cleanup. TEST R12,R12 at
  0x5a38802 selects 0x5a38a1e on zero. Only this edge reloads the
  index and active pointer for the store at 0x5a38a4e. Otherwise
  0x44cc3e and 0x4425c4 report the save error with target, old and
  proposed indices at line 124. Both outcomes join the denial path
  at 0x5a36a9a for another local directory lookup.

## Implementation and limits

The independently authored TimeLockInput method in
src/node-runtime/src/time_lock.rs models one scan of decoded records
and a single in-memory writer callback. It assumes normal returns from
clock, allocation, directory and diagnostic helpers. Tests use synthetic
inputs including a trailing slash in home, zero at the active floor,
u64::MAX and a nonzero writer word with zero low half. No captured
execution, real save, update, external artifact, ABI or byte comparison,
durability, runtime integration or gate claim. Next trace the effect of
the subsequent local scan on input +0 (last).

## Reproduce

From repository root after make doctor verify and make index fde-index.
GNU binutils 2.42. The following produces static.log with symbol
annotations removed and no byte masks. FDEs provide coordinates only.

```bash
set -eo pipefail
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | sed -n '1p'
readelf --version | sed -n '1p'
grep -E '^0x(5a35f50|5a69c10|15024a0)' work/index/node-115-fde.tsv
readelf -Wr "$elf" | grep -E '^00000000064(b8860|b8878|b8890|df508|df6e8|e0918|e09e8|e09f8|e0a00|e0b18|e1248) '
for range in 5a35f61:5a35f79 5a3663c:5a36646 5a369d9:5a36adb 5a37a34:5a37a90 5a37cd8:5a37dd0 5a381d7:5a38235 5a3832a:5a38346 5a384c6:5a38507 5a385c5:5a3894b 5a389de:5a38a56 5a38b3a:5a38b75 5a69c21:5a69cb0 15024b1:15024bd 1502547:150257f 150263f:150267e; do
    objdump -d -Mintel -w --start-address=0x${range%:*} --stop-address=0x${range#*:} "$elf" | grep '^ ' | cut -d'<' -f1 | sed 's/ *$//'
done
for range in 43bec9:43bee4 64b8860:64b88a8 4482cd:4482fc 44bfcb:44bfde 93ae61:93ae93 93aeb0:93aee0 43b078:43b0cd 46ea12:46eada 93ad97:93adbf 44f615:44f62b 433785:43378f 44cc3e:44cc5b 4425c4:442605; do
    objdump -s --start-address=0x${range%:*} --stop-address=0x${range#*:} "$elf" | grep '^ ' | sed 's/ *$//'
done
```

Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f), existing lockfile.
With only the new integration test on the test base run the first
command for before.log (exit 101, compiler errors from E0599 onward).
With the implementation run the remaining commands for after.log
(10 passed, test output only). Dependency warnings omitted.

```bash
cargo +stable test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/release7/target --test time_lock_result
rustfmt +stable --edition 2024 --check src/node-runtime/src/time_lock.rs src/node-runtime/tests/time_lock_result.rs
cargo +stable test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir work/release7/target --test time_lock_result --test time_lock_deadline --test time_lock_request --test time_lock_quorum -- --test-threads=1
```

In a scratch copy after the successful build, run the following in
a subshell for control.log. Each mutation failed the dedicated suite.
The restored suite passed again. Thread IDs and timings can vary.

```bash
set -e
f=src/node-runtime/src/time_lock.rs
w=work/release7
cp "$f" "$w/original.rs"
trap 'cp "$w/original.rs" "$f"' EXIT
for edit in 's/\&path) == 0/\&path) as u32 == 0/' 's/Some((index, Release::Allowed))/Some((index, _))/' 's/if self.publisher/if !self.publisher/'; do
    echo "$edit"
    sed "$edit" "$w/original.rs" > "$f"
    status=0
    cargo +stable test --offline --locked --manifest-path src/node-runtime/Cargo.toml --target-dir "$w/target" --test time_lock_result -- --test-threads=1 > "$w/mutation" 2>&1 || status=$?
    echo exit=$status
    test "$status" = 101
    grep -q '^test result: FAILED' "$w/mutation"
    sed -n '/^running 3 tests/,$p' "$w/mutation"
done
```
