# RE-002 #3929 · ethabi scalar token dispatch on node #115

Linux x86-64 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Review base `fb902e17b6a05d0b0f6a9669987d044804705360`. This packet owns only
the reference probe, extraction, comparison and evidence here.

## Candidate for coordinator review

The catalogue has no overlapping window at **[0x169df80, 0x169e1c4)**.
FDE 0xcc56e4 covers 580 bytes. The ethabi 18.0.0 ThinLTO object for
`encoder::encode_token_append` matches 528/528 fixed bytes. All 52 raw
differences lie in 13 four-byte ELF RELA fields with addend -4. See
[reference.json](reference.json) for object bytes, offsets, types, addends
and names and [offline.log](offline.log) for hashes and linked destinations.
The object hex comes only from the public build. The verifier independently
checks each field against an instruction operand and a pinned target VA.
Types 2, 4 and 9 are PC32, PLT32 and GOTPCREL. No other masks apply.

The prior [binding study](../RE-002-node115-rust-ethabi-encoding-bindings/)
stops at head and padding helpers. Here the head helper tail-jumps at
0x169e60e and the head/tail loop calls at 0x169e2b3 into the same function.
The latter's bytes/string case jumps at 0x169dfcf to the known pad helper
0x169de60. Four grow calls use the same 0x64e2160 slot as that helper.
The catalogue now identifies 0x169c890 as RawVec grow_one. The other GOT
targets agree with slice_index_fail, panic_fmt and imported memcpy.
The Debug pointer at 0x169d4d0 has a generic formatter attribution only.

The unsigned guard above 6 leads to the nested-token panic. Each signed
table entry at 0x47b754 is relative to the table base. The corresponding
object PC32 addend minus its table offset gives the function-relative
destination. All seven agree, including the shared cases. Traversal follows
both conditional edges, treats the two panic calls as terminal and permits
only unreachable NOPs. Inferred from the public enum and matching dispatch,
tags 0/1 are Address/FixedBytes, 2/6 Bytes/String, 3/4 Int/Uint and 5 Bool.
The integer block loads four limbs at +8 through +32, byte-swaps each and
stores them in reverse order in a 32-byte word.

Both [inventory](../RE-002-node115-vendor-inventory/inventory.json) and
[provenance](../RE-002-build-provenance/provenance-115.json) leave the
version null. The latter's 0x441162 is the vendor substring inside the
59-byte path at 0x441145. Two relocated locations identify encoder.rs
43:49 and 176:14, consistent with the fixed-byte slice and nested panic.
The latter also has the expected format literal. This supports compatibility
for this function. No private delta is required here. Other releases or
forks could emit the same code. Exact node Cargo graph, flags, feature
selection, other bodies, runtime bindings and reachability remain open.
No gate or registry edits.

## Reproduction

Run from the checkout root with the indexed ELF. Python 3.12.3,
Capstone 5.0.7 and pyelftools 0.32 were used. No captured code runs.

```sh
p=research/work-items/RE-002-node115-dep-vendored-crates-ethabi-proof
mkdir -p work/eth
make doctor >work/eth/doctor 2>&1
make verify >work/eth/verify 2>&1
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/verify.py" >work/eth/replay
cmp work/eth/replay "$p/offline.log"
```

The three mutations run after authentication, exercising the comparator
directly. Each must fail for its own reason. To regenerate the source side
with cached locked crates and a fresh target directory, run

```sh
CARGO_TARGET_DIR=work/eth/final cargo +1.95.0 rustc --offline --locked --manifest-path "$p/Cargo.toml" -j2 --release -- -Csave-temps
python3 "$p/verify.py" --extract work/eth/final/release/deps >work/eth/from-build
cmp work/eth/from-build "$p/reference.json"
```

Tested with rustc 59807616e, LLVM 22.1.2. Cargo.lock pins the probe only.
Its ethabi archive SHA-256 matches the vendor census build1 lock
(`7413c5f74cc903ea37386a8965a936cbeb334bd270862fdece542c1b2dcbc898`).
The reference uses the MIT option, see LICENSE-ethabi. The probe disables
ethabi defaults and enables release ThinLTO and overflow checks. An earlier
standalone unpacked library build with release, no default features,
one codegen unit and --emit=obj yielded 636 bytes (0x27c) and a separate
U256 conversion relocation. That configuration fails the extent check.
Several inputs changed between builds, so this does not isolate a flag.
