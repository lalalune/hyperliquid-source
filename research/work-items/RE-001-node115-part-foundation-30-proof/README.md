# RE-001 #3906 foundation 30, node #115 wait deadlines

Linux AMD64 ELF SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reviewed checkout `62418c8485ffdd7c8a6c9a5378e2dde96647c981`, original crate revision
`f55d8380cc886f0a63cc4a8c6e1ad6bc322d151f`. All addresses are ELF VAs.
The sole no_std lib.rs had one arithmetic API, four tests and no Cargo
dependencies. The prior billion-remainder packet left caller consumption open.
This change shares its reciprocal quotient and adds wait_deadline plus two tests.
The catalogue already has raw native matches for 45/45 leaf and 4063/4063
caller bytes. No additional registration or gate credit is requested.

## Observations

offline.log records the CIE-linked FDE headers, decoded helper bodies, caller
slices and PLT jump slots resolved through .rela.plt. Fixed CIE 0xca6ed8
uses PC-relative signed 32-bit starts. The 843 instructions in
[0x6367e60,0x6368e3f) decode without gaps. A direct intraprocedural CFG
follows both conditional edges and assumes calls return. Removing either
site's own comparison branch, conditional move, copy call or remainder call
cuts the path from entry to its respective timed wait.

* After gettimeofday, 0x6368070 and 0x63686b8 scale the second stack word
  by 1000. Helper 0x63bfb70 adds this to the first word times a billion
  at [rbp-0x178]. Both multiplies retain the low qword.
* At 0x6368080 (r15) and 0x63686c8 (rbx), equality to -1 branches to
  0x6368235 and 0x6368981 respectively, leading to pthread_cond_wait.
  An initial dominance check failed for these untimed calls. Independent
  fallthroughs from 0x6368230 and 0x636897c bypass the compares. Replay
  checks this counterexample for each site.
* Otherwise cmovae into r9 or cmovb into rbx selects the unsigned maximum
  with 100000000. The interval survives in r15 or rbx. There is a separate
  update involving 0x63bfcf0 and [rbp-0x170]. For the timed argument,
  0x63bfbf0 copies [rbp-0x178] to [rbp-0x168] and 0x63bfc30 adds the
  selected interval there without overflow handling.
* Calls at 0x6368104/0x636873f and 0x6368113/0x636874e pass that same
  address to 0x63bfba0 and 0x63bfbc0. Their high products use the same
  reciprocal and shifts. The second subtracts quotient times a billion.
  RAX stores land at [rbp-0x150] and [rbp-0x148]. RDX points at the pair
  via r15 or the spill [rbp-0x1b8] set at 0x63685bf. Both calls
  (0x636812d/0x6368769) resolve to pthread_cond_timedwait.

## Interpretation and limits

The imports and SysV argument flow support a timespec deadline with a
100 ms minimum interval. None models the untimed choice at these compares
only. A computed all-ones deadline still takes the timed call. Assume valid
timeval words, ordinary ABI preservation and disjoint scheduler storage.
Out-of-range words exercise machine arithmetic only. The verifier compares
optimized independent Rust against a manual arithmetic lift using decoded
operands, including the full-width product for each helper. No normalization,
emulation, captured execution, Rust byte identity or runtime reachability
claim. The scheduler flag, other clock update, locking, wait result and
remaining caller paths are outside the projection. Next trace the origin
of the intervals and the separate untimed entries.

## Evidence

Linux x86-64, Python 3.12.3, Capstone 5.0.7 x86-64 detail, pyelftools 0.32,
rustc 1.95.0 (59807616e, LLVM 22.1.2). Run from repository root.
tests.log captures the six tests. offline.log includes the two rejected
in-memory corruptions (conditional opcode and rel32 displacement) and
240 cases shared by both site lifts. The probe compiles only project Rust.

```sh
set -e
export CARGO_BUILD_JOBS=2
p=research/work-items/RE-001-node115-part-foundation-30-proof
s=src/node115-billion-remainder
make doctor
make verify
python3 research/work-items/RE-001-node115-billion-remainder/verify.py
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml -- --check
cargo +1.95.0 clippy --offline --locked --manifest-path $s/Cargo.toml --all-targets -- -D warnings
cargo +1.95.0 test --offline --locked --manifest-path $s/Cargo.toml -- --test-threads=1 > work/f30tests
sed -i '${/^[[:space:]]*$/d;}' work/f30tests
diff -u "$p/tests.log" work/f30tests
python3 "$p/verify.py" > work/f30out
diff -u "$p/offline.log" work/f30out
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
