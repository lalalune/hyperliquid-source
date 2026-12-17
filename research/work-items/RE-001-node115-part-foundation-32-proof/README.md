# RE-001 #3906 foundation · empty prefix and four caller entries

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested tree based on `2973fb5647009ec74c3ae5219c0a7535e87a8f9d`.
Only implementation unit is `src/node115-byte-prefix-step-projection/lib.rs`,
a no_std library with no Cargo dependencies. node115-base reexports it.
The public step signature gains the state address as its second argument.
No direct uses through that reexport were found in the Rust source search.

## Evidence

- Test results: Linux x86_64, Python 3.12.3, pyelftools, Capstone 5.0.7,
  rustc 1.95.0 (59807616e). Four unit tests passed in each profile.
- Proof of change: base.log reproduces the incorrect empty pair [167,120]
  for data pointer 0x1278 and incoming DL 0xa7. With state at 0x2040 the
  correct pair is [167,64]. probe.rs covers all 256 SIL values at the same
  data pointer, four selectors times empty/BF/C0/C1 and three exclusions.
- Runtime logs: offline.log and rust.log. Static ELF reads only. The negative
  control changes the ModRM at VA 0x5434c21 in a private copy, redecodes
  the valid DL store and rejects it independently of digest checking.

The prior byte-prefix-step packet correctly described SIL but the Rust
projection used the data pointer. The zR CIE and two PC-relative FDEs
in .eh_frame give the intervals and body hashes in offline.log, consistent
with work/index/node-115-fde.tsv. All addresses here are ELF VAs. In
[0x5434bb0,0x5434c2f) the zero count branch at 0x5434bb7 bypasses
the load of [RSI+16]. XOR EAX,EAX and the jump preserve RSI and DL.
The shared stores at 0x5434c1c and 0x5434c1f take DL and SIL.
The LEA resolves to 0x64b0270 before load bias.

The prior byte-prefix-caller-output packet left input selection open.
In [0x534f7a0,0x5350b9a), R14 saves RSI across the call to 0x48e7970.
Assuming normal callee-save behavior, all four arms restore the state
address from R14. When [RSP] equals 9, [RSP+1] indexes signed dwords
relative to 0x920b04. These four entries resolve to instruction starts.

| Selector | Block | Direct call | Qword at RBX for C0 |
|---:|---|---|---:|
|18|0x535046f|0x5350475|38|
|40|0x534ff51|0x534ff57|60|
|79|0x534f9ab|0x534f9b1|99|
|113|0x534fb65|0x534fb6b|133|

Each post-call JNE reaches 0x535048c for leaf tags other than 9.
Two MOVUPS loads and stores copy all 32 scratch bytes to RBX+8,
including bytes the leaf did not write, then store 134 at RBX.
All selected paths return through 0x5350b42. The verifier derives the
four expected qwords from decoded stores, handles both JNE lengths and
prints the instructions for manual review. Rust models initialized
scratch supplied by the test. Actual padding values, DL after the prior
call, selector production, other entries, descriptor meaning, indirect
callers and runtime reachability remain unresolved. Discriminant is a
local interpretation. None from dispatch_prefix means outside scope.

The catalogue already records relocation-qualified windows for both
FDEs (123/123 and 4410/4410 non-relocation bytes respectively).
No new registered bytes, masks, compiler identity or full gate claimed.
No matching leaf address in seed-candidates.json. The comparison here
is behavioral against static instructions. No captured code ran.

## Reproduce

From repository root with the pinned ELF present, run the following.
The verifier compiles only independently authored Rust using -O.

```sh
s=src/node115-byte-prefix-step-projection
p=research/work-items/RE-001-node115-part-foundation-32-proof
export CARGO_TARGET_DIR=$PWD/work/f32target
cargo +1.95.0 fmt --manifest-path $s/Cargo.toml --check
for mode in '' --release; do
  cargo +1.95.0 test --manifest-path $s/Cargo.toml --locked --offline -j2 $mode
done
cargo +1.95.0 clippy --manifest-path $s/Cargo.toml --locked --offline -j2 --all-targets -- -D warnings
python3 $p/verify.py >work/f32replay
cmp work/f32replay $p/offline.log
(cd $p && sha256sum -c MANIFEST.sha256)
```

For the failing baseline (exit 101), the original run used 62418c8485,
with identical lib.rs on the tested base. Replay from root after setting
s and p above.

```sh
git show a8a597a5cd:$s/lib.rs >work/f32old.rs
cp $p/base.rs work/f32base.rs
rustc +1.95.0 --edition=2024 --crate-type=rlib --crate-name prefix work/f32old.rs -o work/libprefix.rlib
rustc +1.95.0 --edition=2024 work/f32base.rs --extern prefix=work/libprefix.rlib -o work/f32base
work/f32base
```
