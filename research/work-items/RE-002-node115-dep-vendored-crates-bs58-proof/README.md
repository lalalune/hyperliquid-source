# RE-002 #3929 | bs58 decoder and native caller on #115

Linux x86-64 node SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `6990db6907c5f0c2f17abdb2401d9f75268feab0`. Static only.

## Coordinator candidate

Foundation / vendored-crates, bs58::decode::decode_into, half-open
`[0x161b4d0,0x161b85f)`, FDE 0xcbdd00. No overlapping catalogue window
at the tested base. `decode.hex` is the unlinked Cargo object section
(hex, offset 0, length 911) from the MIT option of bs58 0.5.1, with the
archive's LICENSE-MIT preserved. Body hashes are in offline.log.
All 895 bytes outside the following four disp32 fields agree. All 16
field bytes differ. No instructions, branches or padding were removed.

| Object offset | x86-64 relocation, addend -4 | Linked destination |
|---|---|---|
| 875 | PC32 | 0x6403fa8, decode.rs 428:32 |
| 886 | GOTPCREL | 0x64df570 -> 0x16817e0 |
| 893 | PC32 | 0x6403f90, decode.rs 448:11 |
| 907 | GOTPCREL | 0x64df570 -> 0x16817e0 |

The verifier follows both object location pointers to src/decode.rs and
checks the longer target path via RELATIVE records. Both undefined object
calls name core slice_index_fail. The target slot resolves statically to
one address. Its implementation and symbol identity remain unverified.

## Observations and interpretation

The vendor inventory's sole file and build provenance's unversioned
directory at file offset 0x443045 agree with the ELF. The full path
starts at 0x443028. No z_forks/bs58/ marker was found. Five distinct
location records link that path to two functions. The verifier parses
three indexed FDEs directly from .eh_frame and checks complete instruction
decoding and local jump boundaries. This does not establish reachability
of every instruction or enumerate every possible indirect caller.

* At 0x44daf80 the nonzero ECX arm loads the Bitcoin alphabet at 0x7d3118
  (128 inverse entries and 58 symbols), prepares an empty vector and calls
  0x3d9e6a0 at 0x44daff2. The other arm tests a lowercase 0x prefix.
* The 376-byte adapter moves R8 to R9, grows the output and calls through
  0x64e1aa8 at 0x3d9e74b. Its RELATIVE addend is the candidate entry.
  Locations 106:21, 107:30 and 108:23 fit Vec decode_with's resize,
  suffix slice and truncate. At 0x3d9e75a the 0x110006 result skips
  error propagation and permits the length update.
* The 580-byte caller checks the same tag, then requires length 32 at
  0x44db01a before copying two 16-byte chunks. This supports plain Base58
  on this route. Neither a checksum-validation claim nor a domain-specific
  name for the 32 bytes follows. Neither outer function is proposed for credit.

With default features alone the decoder is 930 bytes, diverging at +11.
Adding check, cb58 or both enables extra Error variants and yields identical
911-byte sections across those three builds. An exploratory single-CGU
rustc -O build with both gave 937 bytes. The positive result depends on
build configuration. The archive's VCS metadata names
`7d3c9282d2595612e5474df93dd0e017db9b684f`. Its Cargo.lock selects
sha2 0.10.8 for these builds. These are reproducible candidate inputs.
The private lock, precise feature union, release flags, local edits outside
the body and whole-crate identity remain open. No gate or registry change.

## Evidence

- Change types: non-ui
- Test results: Linux AMD64, rustc 1.95.0, make doctor and make verify plus the replay below.
- Proof of change: four object builds, relocation checks and three rejected corruptions in offline.log.
- Runtime logs: offline.log from the verifier only. No captured code ran.

Run from the repository root with the #115 FDE index present. For a cold
cache prepare the pinned public inputs once in an empty scratch directory
under work (skip these commands on the prepared Boat checkout).

```sh
curl -fsSL https://static.crates.io/crates/bs58/bs58-0.5.1.crate -o work/bs58.crate
echo 'bf88ba1141d185c399bee5288d850d63b8369520c1eafc32a0430b5b6c287bf4  work/bs58.crate' | sha256sum -c -
tar xf work/bs58.crate -C work
cargo +1.95.0 build --manifest-path work/bs58-0.5.1/Cargo.toml --lib --locked --release -j2 --features check,cb58
```

Offline replay uses a fresh archive extraction and target directory,
Cargo release defaults with overflow checks enabled, two jobs and the
archive lock. Log comparison assumes the tool versions recorded there.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-bs58-proof
python3 "$p/verify.py" >work/bs58-replay.log
diff -u "$p/offline.log" work/bs58-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
