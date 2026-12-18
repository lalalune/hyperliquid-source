# RE-001 #3906 · JSON object readers with 20-byte keys

Foundation, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `5978c354e7b99cf9945660656bae326472edcff3`. Can the existing
[SmallMap visitor](../RE-001-node115-foundation-small-map-json-wave3/small_map/src/de.rs)
reproduce previously unregistered object arms which all call 0x421a240?

Only 0x373b0a0 and 0x3757050 are new to the registry (1,141 B,
1,071 raw-equal, 1,061/1,061 outside 20 relocations). Main a1ce497609
already registered the other six. Their compiled bytes and comparisons
remain in `prior_controls` in census.json.

## Observations

Each row below covers a complete .text FDE in ELF VAs, end exclusive.
The call column is an E8 site in the parent. All eight parents call a
visitor that checks for another key at 0x3f479f0, reads the key via
0x421a240 and calls a distinct value reader. The row builder follows the
loop. The failure path passes the 13 bytes at 0x79dce8 ("duplicate key")
to 0x46f3240. The growth helper reached through each GOT slot sets r8d to
8 and r9d to the indicated stride before calling 0x43bd550.

| Visitor | End | Parent call | Value | Builder | Stride | Probe value |
|---|---|---|---|---|---:|---|
| 0x3735900 | 0x3735bea | 0x3c997f2 | 0x3f4bfc0 | 0x3cb5d50 | 96 | Signature |
| 0x373b0a0 | 0x373b2e5 | 0x3c73672 | 0x3f4ada0 | 0x3cc4bb0 | 48 | Scalar |
| 0x373b9c0 | 0x373bc22 | 0x3c8ae62 | 0x3f4b8a0 | 0x3cbcc00 | 48 | Triple |
| 0x3745380 | 0x37455f8 | 0x3c7f2c2 | 0x3f48780 | 0x3cb59f0 | 56 | Retired |
| 0x3749720 | 0x3749943 | 0x3ca0872 | 0x3f4aa00 | 0x3cb72d0 | 40 | Choice |
| 0x374f340 | 0x374f5a2 | 0x3c74426 | 0x3f4b160 | 0x3cbc860 | 48 | Schedule |
| 0x37565f0 | 0x3756868 | 0x3c95166 | 0x3f4bf00 | 0x3cc41a0 | 56 | Quad |
| 0x3757050 | 0x3757280 | 0x3c7c8e2 | 0x3f4b7e0 | 0x3cb2070 | 40 | Pair |

## Implementation and comparison

The first single-crate Triple probe emitted a direct growth call and
measured 609 B against 610 B. The separate library push users in
`src/lib.rs` induce the GOT form. `src/main.rs` takes the addresses of two
visitor users, following the Wave 3 harness. Cargo.lock uses local sources.
Neither the probe executable nor the node is run.

Two clean rustc 1.95.0 builds give 8 relocation-qualified windows, 0 whole
raw-equal, 0 unmatched among the eight selected. Of 4,918 bytes, 4,638
are raw-equal and all 4,598 outside the 80 four-byte ELF PC32, PLT32 and
GOTPCREL fields agree. `bodies.bin` contains the original compiler output.
`census.json` records hashes, raw difference offsets, FDE and LSDA addresses,
exception bytes, call sites, operand offsets, types, addends, demangled
symbols and target bindings. The script checks full STT_FUNC sizes, the
compiler exception table against the LSDA, caller instructions, the
duplicate literal, FDE destinations, GOT addends and the PLT import of
_Unwind_Resume. A flipped opcode, truncation and a redirected masked
call are rejected. The last passes the byte mask alone.

Eight distinct compiled instances have six distinct code byte strings.
Triple/Schedule and Retired/Quad each share instruction bytes with
different relocation symbols, value readers, growth slots and builders.
Each instance is used once. The other Signature candidate 0x375a200
calls 0x3cbb520 instead of 0x3cb5d50 and is excluded. The one-word Stamp
probe for 0x373daa0 fails at 741 vs 506 B. These two exclusions give
8 accepted, 1 ambiguous and 1 unequal extent among ten examined here.

## Inferences and limits

The key copy and row strides support layout equivalents. The three-way
ballot gives the error test against 3 at 0x3749819. A bool probe instead
gave 2 and differed by a single non-relocation byte. The names identify
probe types only. The [scheduled-cancel path](../RE-017-scheduled-cancel-state-115/README.md)
independently associates 0x374f340 with that field. Schedule models
its three words, including the two words of optional time. Its array
does not implement that option's wire behavior. The address parser,
payload readers, sort/build, allocator and error helpers remain open
as implementations. Resolved destinations do not establish callee identity.
Full CFI, global placement, vtables, remaining FDE ownership and whole-ELF
identity remain open. No gate change. Next isolate the one-word reader's
out-of-line next_value_seed at 0x3f4bca0.

## Reproduce

Linux x86-64, Python 3.12.3, capstone 5.0.7, pyelftools 0.33, GNU c++filt
2.42. The build script uses offline locked Rust 1.95.0, ThinLTO, 16 CGUs,
opt-level 3 and overflow checks. From the repository root, use fresh output
directories. The saved replay prints VA, model, length, raw equal and
equal outside relocations.

```sh
p=research/work-items/RE-001-node115-foundation-json-address-rows
bash "$p/build.sh" work/row1
bash "$p/build.sh" work/row2
python3 -B "$p/replay.py" work/row1 work/row2
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

For regeneration only, append `--write` to the replay and run

```sh
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify --register
make catalogue
make verify catalogue-check
```
