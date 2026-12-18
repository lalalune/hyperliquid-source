# RE-005 #3912 · Tagged tuple variant opening at 0x5117a00

Action-wire, vendored serde dependency. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline af2f3f58c4. All addresses are ELF VAs. Static work only.
Neither the captured node nor any linked probe ran.

## Evidence

One complete .text FDE [0x5117a00, 0x5117c5e). The first four inbound
calls in [offline.log](offline.log) belong to [0x50cee10, 0x50d037b).
At each site the seven-byte lea into r9 starts 14 bytes before the
call. The referenced one-byte keys are G, C, P and Q in code order.
Each site pushes 2 then 1 for the tuple arity and key length.
This agrees with the four pair variants of ValidatorL1VoteAction.
Nine more rel32 calls lie in the FDE starting at 0x53bf840.
Each passes the VoteGlobalAction literal. Their key bytes and lengths
match M, C, Z, aa, A, F, D, B and dd in that order. All nine operand
offsets from the caller start equal the corresponding PLT32 offsets
in the compiled VoteGlobalAction symbol. The four validator sites
match by tag and arity only. Both compiler callers refer to this
exact tuple symbol.
The replay checks these 13 sites, without claiming indirect caller
coverage or an identity result for either parent.

The callee loads a serializer from +64 and checks its depth at +24
against usize::MAX. The overflow branch at 0x5117c51 leads to the
add-overflow panic. The success path emits an opening brace, calls
0x510d230 with the tag at +32, writes colon and space (0x203a as
little-endian u16) then quotes and escapes the name at +48. The
second key call at 0x5117b1c uses the inner variant. Four cold reserve
sites request 1, 2, 1 and 1 bytes. The unexpected compound branch
uses a 40-byte panic message at 0x91c251.

At 0x5117b21 the requested count is scaled by 64. A nonzero high
six bits or a product above 0x7ffffffffffffff8 selects the allocation
error path. Thus the largest count that passes both checks is
2^57 - 1. Zero takes the aligned empty pointer 8. For nonzero size
the null return path passes alignment 8 and the requested size to
the error routine. The returned aggregate stores capacity, pointer
and zero length at +0, +8 and +16, map state at +24 and the key
slice at +40. These observations and the compiled symbol support
a pretty JSON TaggedSerializer opening with a Vec of serde Content.
They do not establish the downstream field writes.

## Implementation and comparison

[build.sh](build.sh) uses the locked RE-010 alt-action harness with
an Action pretty writer, a wider Vec reserve root and jemalloc. It
keeps serde 1.0.229 unchanged and reuses only the serde_core and
serde_json sections of the [pretty operation patch](../RE-005-pretty-operation-50c35b0/fields.patch).
The borrowed Vec string path reborrows the backing buffer around an
outlined escape call. The map key method is also kept out of line.
These are code generation choices for this probe. Original crate
boundaries and flags remain unknown.

Two clean target directories agree on the 606-byte STT_FUNC, fields,
helper records and frame. Of 606 bytes, 550 agree raw. All 546 bytes
outside 3 PC32, 7 PLT32 and 5 GOTPCREL fields agree. Each field has
width four and addend -4. One relocation-qualified window and zero
raw-equal windows. [census.py](census.py) resolves operands with the
target body filled separately with 00 and ff, using the explicit
helper, slot, literal and diagnostic assignments. Placement reproduces
606 bytes and earns no extra credit. CIE and CFI agree, no LSDA.
The comparison rejects every single omitted field, every destination
increment, endpoint changes and lengths off by one.

The extra Vec reserve root can be removed without changing this object
or field layout. Changing the entry point to compact JSON instead
produces 601 bytes with 13 fields and no colon-space pair. No partial
credit. The comparison retains the unplaced [object code](bodies.bin)
and [relocations and helper bytes](census.json).

## Limits

Four of seven distinct callees match outside their own fields.
The key writer is 517 versus 520 bytes, reserve 127 versus 142 and
native malloc 178 versus 194. Their assignments use call roles.
The allocator and error slots agree with the [allocator packet](../RE-002-node115-dep-rust-alloc-raw-vec-proof/).
Separately, the replay checks all seven destination FDE bodies
against prior linked witnesses, including the three local mismatches.
These independent comparisons leave the local differences intact.
All four indirect slots have R_X86_64_RELATIVE entries. Both diagnostic
records reference the serde_json path, with 664/42 unchanged and
2033/9 versus 2022/9 for depth overflow. Local file paths differ.
No vtable operand was identified. Helper unwind and nested relocations
remain open. No helper, twin, first-party or gate credit. Next compare
the tagged MessagePack openings at 0x51176c0 and 0x5117420.

## Reproduce

From the root on Linux x86-64, Python 3.12, GNU binutils 2.42,
rustc and Cargo 1.95.0, ThinLTO, 13 dependency units and four binary
units. Use fresh directories with the indicated names. Cargo hashes
path dependencies. The original field-order control became the
positive build, hence the directory name tt25control.

```sh
d=research/work-items/RE-005-pretty-tagged-tuple-5117a00
(cd "$d" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x5117a00 --stop-address=0x5117c5e artifacts/node/115/hl-node
objdump -d --no-show-raw-insn --start-address=0x50cee10 --stop-address=0x50d037b artifacts/node/115/hl-node | grep -B4 5117a00
bash "$d/build.sh" work/tt25control
CARGO_TARGET_DIR="$PWD/work/tt25repeat" RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=13 CARGO_BUILD_JOBS=5 \
cargo +1.95.0 rustc --release --offline --locked --target x86_64-unknown-linux-gnu --manifest-path work/tt25control/harness/Cargo.toml --bin indented -- -Ccodegen-units=4
bash "$d/build.sh" work/tt25negative byte-only
bash "$d/build.sh" work/tt25compact compact
python3 -B "$d/census.py" --builds work/tt25control work/tt25repeat work/tt25negative work/tt25compact
python3 -B "$d/census.py"
python3 -B tools/byte_window_overlaps.py
```

For registration append `--write --register` to the build-backed census
command and run `make catalogue`. The registrar applies the single
dependency delta to dep-vendored-crates-06.json.
