# RE-005 #3912 · SetBole in indented vote JSON

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline ea08a19031 with vote-word (3e6dafbcf1). Static only.
Does the tagged vote writer for DD reach the same SetBole model as
the compact path, and which fields are passed by reference?

## Evidence

In the VoteGlobalAction FDE beginning at 0x53bf840 the instruction at
0x53bfbd3 loads DD at 0x924a3b. The call at 0x53bfbf0 reaches 0x512df80.
Its call at 0x512e0d0 enters [0x53abbf0, 0x53ac3b2), file offsets
[0x53aabf0, 0x53ab3b2). The 18 relative offsets at 0x922a14 all
agree with the compiled table. The dispatch subtracts two from the
first word and selects index one on unsigned borrow.

The pmv, pma and mbs arms pass the word at +8 by value to 0x532ba20.
The pmu arm instead adds eight at 0x53ac1f1 and passes that pointer
to 0x532a800 at 0x53ac218. On the t arm the code at 0x53ac2c8
references +48, clears a stack buffer, and supplies 42 and 20 as
lengths to 0x4e1c140 at 0x53ac31b. The matching helper supports a
20-byte address formatted as hexadecimal. Field keys y and a are
specialized in 0x54389d0 and 0x5438d90. Both literals are checked there.

## Implementation and comparison

The MIT probe adapts the compact packet's model from the shared
serializer source. Pmu uses the Value wrapper from the vote-pretty
probe. Adl.w uses Units. The optional decimal and nonzero word choices
are carried over from RE-005-i3912-set-bole-compact. The original Rust
types are unresolved. Additional in probe.rs makes the compiler share
number, text and field serializers. It is a compilation control outside
the modeled vote enum. Omitting that root produces 3,928 bytes. No
probe or captured binary is executed.

Two builds use the same locked dependencies, a temporary serde_json
1.0.154 copy with the escape loop outlined, four probe units, ThinLTO,
overflow checks and both inlining thresholds at 250. The complete
[object symbol](bodies.bin) agrees at 1,652/1,986 raw positions and
1,630/1,630 outside the 89 zero four-byte RELA fields with addend -4.
The [census](census.json) checks 44 literal references, the switch,
two source locations at ser.rs 747/42 and 664/42, two panic slots and
40 PLT32 destinations. Source paths differ in their prefixes.
42 CFI rows agree and neither side has an LSDA. The replay rejects
both extent changes and one bit flipped per byte, including operands.

The [offline log](offline.log) separates the 12 matching helper bodies
at 27 sites from the eight size mismatches at 13 sites. Definitions in
the caller object take precedence over other units with the same symbol.
One optional word serializer maps to both 0x5438740 and 0x5438290.
Both helpers have the same four targets including 0x5098b20. Neither
is counted. Only SetBole receives credit. No vtable operand observed.
Recursive helper closure, placement and integrated behavior remain open.
No gate change. All 20 target helper intervals already have registry
entries across the shards. The eight differences above concern this
build. For example, the vote-word build matches 993 bytes at 0x532a800
while this probe emits 578. The six calls to 0x5325580 use a 691-byte
body here. The existing node115-alt-action-serialize-5325580 window
covers 724 bytes. Reconciling these in one build remains open.

## Reproduce

From the root on Linux x86-64 with rustc 1.95.0 (59807616e, LLVM 22.1.2),
Python 3.12.3, Capstone 5.0.7, pyelftools 0.33, Bash, GNU patch and
binutils 2.42, use fresh output directories.

```bash
p=research/work-items/RE-005-i3912-set-bole-pretty
sha256sum artifacts/node/115/hl-node
(cd "$p" && sha256sum -c MANIFEST.sha256)
RUSTFLAGS='-C save-temps' CARGO_PROFILE_RELEASE_CODEGEN_UNITS=16 cargo +1.95.0 build -j4 --release --offline --locked --target x86_64-unknown-linux-gnu -p node115-alt-trading-action-serialize -p serde_json -p serde -p tikv-jemallocator --manifest-path research/work-items/RE-010-alt-action-serializers/harness/Cargo.toml --target-dir work/deps71
for i in c d; do
    bash "$p/build.sh" "$PWD/work/deps71" "$PWD/work/boc71$i"
done
python3 -B "$p/census.py" work/boc71{c,d} >work/boc71-replay.log
diff -u "$p/offline.log" work/boc71-replay.log
objdump -d -Mintel --start-address=0x53abbf0 --stop-address=0x53ac3b2 artifacts/node/115/hl-node
```

Capture used --record and a separate --register run through the
existing registry helper.
