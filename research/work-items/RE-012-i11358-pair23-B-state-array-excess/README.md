# RE-012 #11358-B overlong MessagePack state arrays

ABCI state and node runtime, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Patched
`src/node115-abci/src/state/state_file.rs` SHA-256
`a7c61b71452ebbfe9333b1ea1a0bd86b398267fa00e77126a84b8c3131c0ebba`.
Previously the reader returned `Unrecovered` on seeing any excess array length.

## Evidence

`branches.tsv` gives ELF virtual addresses, unmasked instruction bytes and
GNU objdump Intel syntax. The .text file offset is VA minus 0x1000.
Bounds come from the FDE index, with reader names from
RE-012-i11358-state-file-exchange-forms and RE-012-i11358-state-file-absent-fields.

* AbciStateDe [0x3266520,0x3267997) calls Exchange at 0x3266e6b.
  The success path reaches `cmp ebp,1` at 0x32670e4. A different
  count branches to 0x32671a5, stores byte 4 at rsp+0x88 and dword
  1 at +0x8c, then calls 0x30291b0.
* Exchange [0x32caf70,0x32d0916) saves length at rsp+0xe0,
  remainder at +0x58, and calls Locus at 0x32cb193. At 0x32ccb1c a
  zero remainder bypasses the failure. Otherwise the checked subtraction
  gives declared minus remaining. The stores at 0x32ccb34 and 0x32ccb3c
  set byte 4 at +0x9800 and the dword difference at +0x9804 before the
  call to 0x3007980.
* Locus [0x332c430,0x333208d) saves length at rsp+0x58 and tracks
  remaining at +0xf0. The same check at 0x333168f stores byte 4 at
  +0xc78 and dword difference at +0xc7c, then calls 0x3031ba0.
  None of the three excess branches reads a surplus marker.

`counts.tsv` reconstructs a direct control-flow path to each nested
check covering all observed count sites. Calls fall through.
The direct branches between each array entry and its check form an acyclic
subgraph. The verifier chooses a path with the most count sites and
requires it to contain every one. Exchange has an initial unmodified
count, then 16 fields consumed inline and 43 direct helper calls. For
Locus the first three stores account for six fields in pairs, then two
inline decrements and eight helper calls account for the rest.
The 36 distinct helper entries test [rsi+8] as a dword, skip on zero,
and decrement before reading. The table includes bytes through each
store. Thus a fully consumed record with excess reports 59 or 16.
This inference assumes successful child decoding. The graph does not
prove feasibility for arbitrary typed values or follow indirect calls.

## Implementation and comparison

The framer now checks after the known fields, prioritizes child errors,
and stores tag 4 with the consumed u32 at +4. Unspecified bytes are
zeroed locally. The test covers 24 cases of missing or corrupt surplus
up to u32::MAX, child errors, nesting, truncation and an exact root with
trailing bytes. `frame_test.rs` invokes hl-node's `frame` on a temporary
mixed-case .RmP file and checks error words and unchanged input.
All values are synthetic. No captured code was run.

## Reproduce

From repository root after `make fde-index`. Darwin 25.6.0 arm64,
Python 3.12.14, GNU objdump 2.47.20260726, Rust 1.95.0.
The run used a private copy of the crate with the same lockfile and
symlinks to dependencies. Commands after integration follow.

```sh
p=research/work-items/RE-012-i11358-pair23-B-state-array-excess
python3 -B "$p/check.py"
export CARGO_BUILD_JOBS=1 CARGO_INCREMENTAL=0 CARGO_PROFILE_TEST_DEBUG=0
export CARGO_TARGET_DIR="$PWD/work/i11358-state-array-target"
m=src/node115-abci/Cargo.toml
cargo +1.95.0 test --offline --locked --manifest-path "$m" --test state_file_excess --test state_file --test state_file_forms --test state_scalars --test state_guards --test state_times --test state_gas_auctions
lib=$CARGO_TARGET_DIR/debug/deps
rustc +1.95.0 --test --edition 2024 -L dependency="$lib" --extern node115_abci="$(echo "$lib"/libnode115_abci-*.rlib)" "$p/frame_test.rs" -o "$CARGO_TARGET_DIR/frame_test"
"$CARGO_TARGET_DIR/frame_test"
cargo +1.95.0 check --offline --locked --target x86_64-unknown-linux-gnu --manifest-path "$m" --test state_file_excess
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

## Results and limitations

`offline.log` retains redacted excerpts. The baseline with just the new
test failed 2 of 3. All 36 focused tests passed after the patch, plus
one direct file entry test. The Linux cross-check passed. Four corruptions
of the extracted instructions were caught. A separate run with the
paired named projection passed its five tests, these three, and the
direct file test. The duplicate host CLI build was stopped before
tests to avoid competing with the coordinated build. No Docker, native
Linux execution, real state, typed replay, or restart result is claimed.
No compiled-byte comparison, masks, helper closure, linked layout, whole
ELF equivalence or gate change. Next trace the first unsupported typed
child on the Locus array path at the 0x332c6ad call.
