# RE-001 #3906 Foundation stored wake time and flag

Linux x86-64 node #115 SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 3da9357d993801120f681cb114ba9043c7b1b21c. Previously the crate
projected a deadline and elapsed counter. This adds the two pre-wait stores
and their relationship to that deadline in src/node115-billion-remainder/lib.rs
(revision-local SHA-256 aef891f8466d181887e8a8357e421f1554427ff5b8ebebcddd7c6d102a8dbad6).

## Evidence

offline.log records ELF VAs, CIE-linked FDE headers, code and PLT bindings.
The 4063-byte caller at 0x6367e60 selects a finite interval with an unsigned
100000000 floor or branches on an all-ones request. Its two finite paths
call 0x63bfcf0 at 0x63680a4 and 0x63686e8 with rbp-0x170. The full 92-byte
helper first writes the zero qword loaded from 0xb9e838, calls clock_gettime
via PLT 0x63f0b10 with EDI=6 and RSI=RSP, then overwrites that output with
the low qword of seconds times a billion plus the second sample word.
The helper assumes initialized stack output. It does not check the return
code. The final conditional reaches __stack_chk_fail on guard mismatch.

0x63bfc30 adds the selected interval in place. The 8-byte leaf 0x63bfb90
reads it back. CMP and SETE produce the byte at +0xac. The full value is
copied to RSI before any AL change and stored at +0xb0 by 0x63bfb60.
The first pair of pointers is spilled at rbp-0x198 and rbp-0x1a8.
The second byte pointer uses rbp-0x1b0 and the word uses r15+0xb0.
The untimed blocks at 0x6368235 and 0x6368981 instead write one and
all ones directly or through the same store helper. Separate fallthrough
entries can also reach these blocks. The API covers the selection at the
two interval comparisons only.

## Reproduction

From the repository root on Linux x86-64 with Python 3.12.3, Capstone 5.0.7,
pyelftools 0.32 and rustc 1.95.0 (59807616e), run the following. The parent
verify.py supplies the pinned ELF, CIE, PLT and CFG readers. Only locally
compiled Rust runs. The probe uses rustc -O, edition 2021 and the crate's
dependency-free lib.rs. Cargo uses its existing lockfile.

```sh
d=research/work-items/RE-001-node115-part-foundation-30-proof
s=src/node115-billion-remainder
p=$d/stored-wake
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml -- --check
cargo +1.95.0 clippy --offline --locked --manifest-path $s/Cargo.toml --all-targets -- -D warnings
cargo +1.95.0 test --offline --locked --manifest-path $s/Cargo.toml -- --test-threads=1
python3 -B $d/verify.py >work/i39after
diff $d/offline.log work/i39after
python3 -B $d/elapsed-counter/replay.py >work/i39elapsed
diff $d/elapsed-counter/offline.log work/i39elapsed
python3 -B $p/replay.py >work/i39replay
diff $p/offline.log work/i39replay
(cd $p && sha256sum -c MANIFEST.sha256)
```

## Results and limitations

Both site lifts agree with Rust on 216 distinct inputs, including the
stored sentinel collision for clock sample (0,1) and request 2^64-2.
That call remains timed. The actual deadline uses the separate gettimeofday
sample. Clock id, multiplier, helper destination and SETE corruptions fail
at both sites. Nine cargo tests passed. The 240 deadline and 400 elapsed
inputs still reproduce. See tests.log and offline.log.

Assume successful samples, normal SysV returns and separate storage. Extreme
words exercise arithmetic only. WaitPlan is a logical projection of native
dependency behavior. There is no new linked byte comparison, masking,
two-build claim, window registration or gate change. Next trace how each
loop reads the stored flag before choosing another interval.
