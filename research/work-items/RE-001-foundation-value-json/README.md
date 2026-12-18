# RE-001 #3906 · Which ValueState JSON reader occupies 0x1f551f0?

Foundation allocation, vendored serde_json dependency. Linux x86-64 hl-node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b0d6f2521f. Static analysis only.

## Evidence

The [owner inventory](../RE-001-node115-foundation-owner-evidence/functions.tsv)
gives the struct name. Two E8 calls identify the same reader, one from
MapAccess at 0x1dbd9a7 in 0x1dbd910 and one from SeqAccess at 0x1dc3fae
in 0x1dc3e30. The reader calls the destructor at 0x1f55a8b. These are
ELF VAs. Subtract 0x1000 for .text file offsets. Ends below are exclusive.
Both complete ranges agree with .eh_frame and .eh_frame_hdr.

| FDE | Raw equal | Equal outside relocation fields | Fields | LSDA bytes |
|---|---:|---:|---:|---:|
| 0x1f551f0..0x1f5622a | 3853/4154 | 3834/3834 | 80 | 216 |
| 0x1da0300..0x1da0414 | 250/276 | 248/248 | 7 | 36 |

The reader names vks and hvs at 0x5d5168 and 0x5d516b. Both the
sequence and object paths reference 0x2d7c2b0 for the first map and
0x2d71b70 for the second. The first tree cleanup calls dying_next at
0x244be40. The second goes through 0x24726c0. The destructor shifts
the first capacity left by five at 0x1da035b, then scales the second
by four and five at 0x1da03d4 and 0x1da03d8. Its exceptional cleanup
calls 0x1d93c50. This gives two element sizes, 32 and 20.

## Implementation and controls

[stage.py](stage.py) adds one ValueState<Validator, Address, ()> instantiation
to a scratch copy of the [state JSON harness](../RE-001-node115-state-json-readers/harness/).
Only local dependency paths are rebased. Cargo.lock, the map model, release
profile and serde_json 1.0.154 features raw_value and unbounded_depth are
unchanged. The reader and its named drop symbol come from one codegen unit.
The names represent layouts. The distinction between Address and another
20-byte wrapper is unresolved.

[census.py](census.py) checks two builds against #115. The compared post-ThinLTO
objects in units 00 and 11 agree between builds. Only R_X86_64_PC32, PLT32
and GOTPCREL fields of four bytes with addend -4 are excluded. The ordered
destinations in EDGES are observations from #115. They check for drift and
corruption. They do not predict link placement. [census.json](census.json)
retains every object symbol, field and resolved VA, hashes, raw differences,
frame offsets, equal CFI instructions and equal LSDA bytes. [offline.log](offline.log)
includes the exact build identities and controls.

The same build emits a 4154-byte Validator/NoVoter/Signature reader with
234 mismatches outside its own fields. Redirecting the Address map read
to the Validator map passes the mask alone and fails destination validation.
Both checks reject a one-byte shift, both length changes and together all
35440 single-bit mutations when destinations are checked. Among same-length
#115 FDEs only the indicated starts pass the full operand checks.

Only the reader enters the registry. The destructor is a witness. Its
non-relocation bytes also match 0x1888ac0, but that instance calls
0x187ab20 during unwinding. Counting this comparison again as a new
implementation would obscure the shared layout.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc 1.95.0 and LLVM
22.1.2. From the repository root use fresh directories. No captured
executable or probe binary runs.

```sh
d=research/work-items/RE-001-foundation-value-json
python3 "$d/stage.py" work/json12
for out in work/j12a work/j12b; do
  CARGO_BUILD_JOBS=4 CARGO_INCREMENTAL=0 RUSTFLAGS='-Csave-temps -Csymbol-mangling-version=v0' \
    cargo +1.95.0 build --release --offline --locked --target x86_64-unknown-linux-gnu \
    --manifest-path work/json12/Cargo.toml --target-dir "$out"
done
python3 -B "$d/census.py" work/j12a work/j12b >work/json-replay12.log
cmp "$d/offline.log" work/json-replay12.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x1f551f0 --stop-address=0x1f5622a artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x1da0300 --stop-address=0x1da0414 artifacts/node/115/hl-node
```

Append `--write` to the census command to regenerate the compiled body pack
and JSON. For registration run `python3 -B "$d/register.py"` and `make catalogue`.

## Results and limitations

The 33-byte expected struct message, missing and duplicate field format
strings, vtable headers and slot offsets match. Expected::fmt slots at
0x6420070 and 0x6426768 resolve to 0x5c4f180 and 0x292caf0. The check
does not establish their full bodies. Four GOT slots resolve via RELATIVE
and the PLT entry names _Unwind_Resume. Other direct helper edges are
checked against FDE starts and recorded operands. Complete helper
equivalence and the CIE/personality remain open.

The panic Locations for de.rs agree at 1838:17 and 1849:17. At 0x64229e8
read.rs gives 570:9 in #115 and 597:9 in the build. All three paths differ.
The dependency revision, linked data, integrated executable and behavior
remain unproved. No gate change. Next compare the two read.rs discard
locations against other StrRead instances to distinguish a common source
revision difference from a different inlined path.
