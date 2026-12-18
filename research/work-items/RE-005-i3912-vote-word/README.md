# RE-005 #3912 · Pretty JSON for a numeric newtype variant

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Action-wire follow-up to RE-005-i3912-vote-mode (5338882868).
The registered body is a serde_json dependency under foundation,
vendored-crates. No first-party bytes or gate change.

## Evidence

The jumps at 0x53a678e, 0x53ac218 and 0x53be480 converge on
[0x532a800, 0x532abe1), file offsets [0x5329800, 0x5329be1).
The first belongs to the m arm of Mode. Its rebuilt section is byte
identical to the prior object and its relocation at +127 now selects
the matched helper in this build. The remaining two callers are the
SetBole candidate and VoteGlobalAction. Only their inbound edges are
checked here. The helper takes the serializer, a key pointer and length,
and a pointer to a word. It emits an object containing one named value.
The pointer is saved at 0x532a81f and dereferenced at 0x532a95f. The
call at 0x532a967 passes the word to the unsigned formatter. The leading
indentation increment branches on overflow to 0x532abd4. The location
at 0x64a8078 resolves to serde_json/src/ser.rs line 2022 column 9.
The build and target have different source path prefixes.

## Implementation and comparison

The preceding Mode build produced an 884-byte serializer. Its wrapper
kept the integer conversion out of line. This probe removes that hint,
inlines write_u64 and serialize_u64, and keeps the escape loop outlined.
In a scratch copy of the licensed serde_json 1.0.154 source, build.sh
extracts the existing serialize_newtype_variant body into write_variant
with just the two used arguments and self. Retaining a pointer to that
method prevents LLVM from replacing the borrowed word with a scalar.
Blank lines preserve downstream source locations. The original source
structure and build flags are unknown. Four probe units match. Eight
give 903 bytes. Several u64 wrappers can yield the same code. The
selection follows the Mode call symbol and counts one target extent.

Two builds with shared dependencies reproduce the complete symbol
[bodies.bin](bodies.bin), [fields and helper checks](census.json)
and [offline results](offline.log). 935/993 bytes agree raw and
925/925 outside the 17 zero four-byte RELA fields with addend -4.
Twelve PLT32 calls reach reserve ten times, escape once and itoa once.
Four GOTPCREL references resolve to memcpy and panic on addition
overflow. The PC32 field references the location. Sixteen CFI rows
agree and neither side has an LSDA. The verifier rejects shortened
and extended inputs and one bit flipped at each byte, including
relocation redirects.

The same build also qualifies all four Rust destinations, with no
additional credit, over 142, 552, 322 and 25 bytes respectively.
Nested operands include the escape, hex and decimal digit tables,
reserve and panic paths. The itoa location check is target-only.
Recursive helper identity, helper unwind, the memcpy implementation,
final placement and integrated behavior remain open. No vtable
operand observed. Next check the other numeric arms in the
1,986-byte SetBole writer at 0x53abbf0.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e, LLVM 22.1.2), Bash, GNU patch,
binutils 2.42, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33.
From the repository root in fresh directories. ThinLTO, overflow
checks and both inlining thresholds at 250. Static only. The linker
is disabled for the probes. No captured program or probe executes.

```bash
p=research/work-items/RE-005-i3912-vote-word
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build -j4 --release --offline --locked --target x86_64-unknown-linux-gnu -p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator --manifest-path research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml --target-dir work/deps71
for i in a b; do
    bash "$p/build.sh" "$PWD/work/deps71" "$PWD/work/wv71$i"
done
python3 -B "$p/census.py" work/wv71{a,b} >work/wv71-replay.log
diff -u "$p/offline.log" work/wv71-replay.log
objdump -d -Mintel --start-address=0x532a800 --stop-address=0x532abe1 artifacts/node/115/hl-node
```

Initial capture used --record and a separate --register replay with
the repository shard helper.
