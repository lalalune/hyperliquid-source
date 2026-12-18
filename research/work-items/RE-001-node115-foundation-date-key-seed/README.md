# RE-001 #3906 · Date keys in JSON map rows

Foundation, serde_json dependency. Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Can the Date/Wei visitor and its 188-byte key reader be reproduced in
one build, including the date format data? Source reference is the
[Date/Wei probe](../RE-001-node115-foundation-json-date-wei/) and
its manifest. The latter pins the original probe, lock and control body
records. Comparison code adapts the MIT foundation margin-value-seed
and json-time replays.

## Evidence

ELF virtual addresses. The .eh_frame entry covers [0x3f47d40, 0x3f47dfc).
The call at 0x37386e3 in 0x3738670 corresponds to its first compiler
relocation at +0x74. The replay follows that exact symbol to the
reader. Two further calls at 0x37419d5 and 0x3758ef9 reach the same
entry. These are selected xrefs only.

The reader calls 0x3f479f0 at +0x10. The first two result bytes
control the error and no-key branches. The latter clears the first
eight output bytes. The increment of the offset at +0x28 is guarded
against UINT64_MAX. The indirect parse call at +0x56 goes through
0x64e08f8 to 0x5c56b60. Tag 2 bypasses the call to 0x44ebd10 at
+0x71. Its result tag 1 selects error. Otherwise the reader stores
the date word at +4 and clears the output tag. These roles are
inferred from the matching serde_json and chrono specializations.

## Implementation and comparison

The original single-key build keeps the key check inside a 414-byte
function. Retaining a second reader for chrono::NaiveDateTime and Wei
makes has_next_key a separate function. Both variants give the same
588-byte Date/Wei caller. The added reader is a code generation
control. It does not establish another wire type in the target.

Two independent rustc 1.95.0 builds agree. One relocation-qualified
function, zero raw-equal functions. 169/188 bytes agree raw and 168/168
agree outside five four-byte PLT32, GOTPCREL and PC32 fields, all with
addend -4. [census.json](census.json) records offsets and destinations.
The zR CIE agrees and the 44-byte FDE agrees outside the CIE reference
and initial PC. No LSDA. [offline.log](offline.log) records both
builds and controls. A one-byte shift, a low bit flip in every byte,
a valid datetime visitor and a different Location with identical
coordinates all fail the comparison or binding checks.

Both directly called functions also qualify in each build. These
are controls with no new credit. The key check at 0x3f479f0 matches
343/355 raw and 343/343 outside three fields. The date visitor at
0x44ebd10 matches 318/337 raw and 317/317 outside five fields. Its
two PC32 references with addends -4 and 188 bound one format table
at [0x6405480, 0x6405540). All 192 bytes agree before relocation.
The object has two absolute pointers at +56 and +128. Both target
RELATIVE addends are 0x46c5e8. Each refers to the same single byte
0x2d with length one, as in the compiled chrono object.

## Reproduce

From the repository root on Linux x86-64, Python 3.12 with assertions,
Capstone 5, pyelftools, GNU c++filt, rustc 1.95.0 and LLVM 22.1.2.
Use fresh paths. build.sh copies the pinned Date/Wei Rust sources
under work/, adjusts relative dependency paths and adds one reader
reference. Both builds use locked offline Cargo, ThinLTO, 16 codegen
units, overflow checks and v0 symbols. Static only, no executable runs.

```sh
p=research/work-items/RE-001-node115-foundation-date-key-seed
d=research/work-items/RE-001-node115-foundation-json-date-wei
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
bash "$d/build.sh" work/date25-1
for i in 1 2; do bash "$p/build.sh" "key28-$i"; done
bash "$p/build.sh" date140-28 older
python3 -B "$p/replay.py" --control work/date25-1 work/key28-{1,2}/target --older work/date140-28/target >work/key28-replay.log
cmp "$p/offline.log" work/key28-replay.log
python3 -B research/work-items/RE-008-alt-state-decoders/census.py --packet "$p" --verify
python3 tools/byte_window_overlaps.py
```

Initial capture adds --write to replay.py. Registration adds --register
to census.py and runs make catalogue.

## Parser control and remaining gaps

The source Location for serde_json/src/read.rs is 597:9 in 1.0.154
and 570:9 at 0x648f428. A third build with the 1.0.140 revision
used by the [reserve-link packet](../RE-002-node115-serde-json-reserve-link/)
matches 570:9 and reproduces the same caller, reader, direct callee
comparisons and table. The exact parse_str symbol reached through
the second relocation still spans 1,069 bytes in both ThinLTO builds
versus 619 at 0x5c56b60. The coordinates alone cannot establish
the revision.

With the same older lock and Cargo lto=false, the caller still
qualifies but the key reader grows to 192 bytes and the chrono visitor
shrinks to 63. The 619-byte StrRead parser now qualifies with 573
raw bytes and all 559 outside 15 fields. Its four Location line
and column pairs agree. The two external memcpy references share
0x64df508. Their external binding remains unchecked. These are
separate controls, with no additional registration. [local.log](local.log)
includes both size misses and every displacement. Run after the
older build above with GNU ar from the repository root.

```sh
CARGO_PROFILE_RELEASE_LTO=false bash work/date140-28/build.sh work/date140-28/local
mkdir work/no-thin28
(cd work/no-thin28 && ar x ../date140-28/local/x86_64-unknown-linux-gnu/release/deps/libserde_json*.rlib)
python3 -B "$p/local_control.py" work/date140-28/local work/no-thin28 >work/local28.log
cmp "$p/local.log" work/local28.log
```

Next compare which calls ThinLTO imports into StrRead. There is
no single-build match for the whole path. Recursive helper, vtable,
data and linked identity remain open. No gate change.
