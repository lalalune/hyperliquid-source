# RE-010 #3924 arm 21 validator_l1_vote entry

Component `action-dispatch`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `979e2fa219541d989738686f494d3d5c00d0d557`. The input sources
were unchanged on recheck at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`.
Static ELF comparison and offline Rust tests only. No captured code ran.

## Result

Can Rust share the validation temporary and vote result slot in all three
entry bodies? Yes. Changing how the error propagates removes 18 differences
per entry outside the 15 four-byte relocation fields. The comparison covers
three full FDEs. [records.json](records.json) retains every old difference,
binding, switch addend, unplaced unwind record and linked range hash.
[rebuilt.hex](rebuilt.hex) is the unplaced compiler output common to the three.

| Copy | ELF VA range, end exclusive | Table bases | Direct and wrapped call sites |
|---|---|---|---|
| Central | 0x285c300..0x285c72f | 0x5f7a1c, 0x5f7a38 | 0x2bdc48d, 0x2c13877 |
| Timed | 0x50a4f80..0x50a53af | 0x919ce8, 0x919d04 | 0x55fa389, 0x5538697 |
| Recording | 0x50a53b0..0x50a57df | 0x919d20, 0x919d3c | 0x55fb459, 0x5530fc7 |

Each body has 1,013/1,071 raw equal bytes before placement. Equality outside
the fields goes from 993 to 1,011 of 1,011 bytes. With the bindings applied
all 3,213 code bytes match, as do the 42 table cells (168 bytes), three
80-byte FDEs and one shared 24-byte CIE. No registration or gate change.

## Evidence

[entry.rs](entry.rs) extends the MIT [prior probe](../RE-010-node115-validator-l1-vote-entry/l1vote.rs).
It keeps a local validation result and borrows the entire result on failure
through `errors::report_error` in its own module. On the success path it
clones the action, applies the vote and wraps the returned byte. In the
optimized compiler IR the 96-byte validation fragment gains a lifetime start
and end. The immediate at +0xa changes from `48 81 ec a8 01 00 00` to
`48 81 ec 48 01 00 00`. At +0x379 the result address changes from
`[rsp+0x130]` to `[rsp+0xd0]`, sharing storage with the validation error
tail on the alternate path. Restoring only `action.validate()?` in this
candidate reproduces the entire old unplaced body. This demonstrates a
working source spelling, leaving original source and exact flags inferred.
No manually altered IR, instructions or extra masks are used.

The action argument is in rsi, the user in rdx, state in rcx and the reply
pointer in rdi. The compare checks all six direct E8 calls, the handler
extents and their .eh_frame_hdr entries. The earlier
[caller analysis](../RE-010-node115-validator-l1-vote-entry/README.md)
traces the switches from outer tag 0x9b. The E token uses the decoder's
64-bit width on this target. Whole-value copying in this body alone would
also allow the earlier 32-bit probe. The reduced error enum carries no
owned validation values. Its Copy implementation does not generalize to
the production error type. O payload and response variants model layout
only where the entry requires it. Actual state layout is opaque here.

Compiler RELA records in `fields` are offset, type, addend and normalized
symbol role. Two PC32 fields reach the table pair, two PLT32 fields reach
the converter and vote function, and eleven GOTPCREL fields reference four
slots. The comparator uses symbol VA plus addend minus field VA for each,
including all table entries. It checks the import of memcpy at 0x64df508
and RELATIVE bindings for token validation, allocation and allocation failure.
Direct targets are checked as indexed FDE starts. Every placed byte must
match. The CIE backward distance and PC-relative FDE initial location are
recomputed at each VA. These FDEs have no LSDA. Controls change the frame
size, a length predicate, all 15 fields, all 14 table cells, four FDE
positions and one CIE byte individually. All 108 changes fail comparison.

## Reproduce

Run from the repository root. Tested on macOS arm64 with Python 3.12.14,
pyelftools 0.33 and rustc 1.95.0 (59807616e, LLVM 22.1.2) with the
x86_64-unknown-linux-gnu standard library installed. The verifier invokes
rustc directly with edition 2021, opt-level 3, overflow checks, 16 CGUs,
ThinLTO and object/LLVM IR emission. Its only support rlib is the pinned
[allocator shim](../RE-010-i3917-bridge-rebuild-word-collector/allocator.rs)
used for jemalloc call shape. No Cargo dependency resolution or linking of
the comparison objects is required. Two fresh builds must agree. Output
and input hashes are in the records, manifest and [offline log](offline.log).

```sh
p=research/work-items/RE-010-i3924-pair23-A-validator-l1-vote
mkdir -p work
export TMPDIR="$(mktemp -d "$PWD/work/arm21-XXXXXX")"
python3 -B "$p/verify.py"
python3 -BO "$p/verify.py"
python3 -B research/work-items/RE-010-node115-validator-l1-vote-behaviour/verify.py
rustc +1.95.0 --edition=2021 --test "$p/entry.rs" -o "$TMPDIR/native"
"$TMPDIR/native"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
# Negative control, expected to fail at D_len21
sed 's/s.len() <= 20/s.len() <= 21/' "$p/entry.rs" > "$TMPDIR/entry.rs"
cp "$p/tests.rs" "$TMPDIR/"
(cd "$TMPDIR" && rustc +1.95.0 --edition=2021 --test entry.rs -o bad)
"$TMPDIR/bad"
```

## Behavior and limits

The [existing offline interpreter](../RE-010-node115-validator-l1-vote-behaviour/README.md)
reproduced its 62 rows on each copy and detected all eight altered inputs.
[tests.rs](tests.rs) checks replies, forwarding, cloned strings, capacities,
flags, addresses and propagation of a downstream failure for 61 corresponding
typed scenarios. It uses test doubles for token validation, O conversion and
state transition. The unused O niche word 0x8000000000000012 is covered
only by the interpreter to avoid constructing an invalid Rust value.
The tests compare typed fields, excluding unwritten payload bytes and
padding. Copying, allocation and the conversion ABI remain bounded to this
entry. The two direct call boundaries in the object are local Rust functions
forwarding to external declarations. No body credit is claimed for these
functions, the token check, allocation, memcpy or vote state effects.
Next compare the path-specific vote transitions 0x2bef7b0, 0x54cbc70
and 0x54cc2e0 including emitted records, error precedence and unwind paths.
The broader component remains open.
