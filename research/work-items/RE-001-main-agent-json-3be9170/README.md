# RE-001 #3914 · Pretty JSON for MainAgent and ExtraAgent

Linux x86-64 node #115, l1-shared, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Probe base 55710c1d70. This extends the MIT probe and locked build from
RE-010-node115-agent-json-serialize-partial. Two complete functions are
compared, disjoint from the four surrounding MessagePack windows.

## Offline replay

From the repository root, use rustc 1.95.0 (59807616e, LLVM 22.1.2),
pyelftools 0.33, Python 3.12 and Linux x86-64.

```sh
J=research/work-items/RE-001-main-agent-json-3be9170
tmp=$(bash "$J/build.sh")
python3 -B "$J/census.py" "$tmp"
objdump -d -Mintel --start-address=0x3be9170 --stop-address=0x3be9435 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3be99b0 --stop-address=0x3be9cb5 artifacts/node/115/hl-node
readelf -Wr "$tmp/first/release/hl_l1s_maser_bin"
python3 tools/byte_window_overlaps.py
```

build.sh stages the existing harness under work/, substitutes lib.rs, leaves
the lock and vendored crates intact and compiles twice in clean target
directories with release ThinLTO, opt-level 3, overflow checks and 16 L1 CGUs.
It runs neither ELF. The build logs stay under work/. For registration use
python3 -B "$J/register.py" and make catalogue with the packet staged.
The census registrar emits inline rows. The wrapper passes only the two
new entries and their owner shard through shard_byte_windows to preserve
all other inline entries and shards.

## Target observations

| Inferred type | .text FDE (ELF VA, end exclusive) | E8 site | Raw equal | Outside relocation fields |
|---|---|---|---|---|
| MainAgent | 0x3be9170..0x3be9435 | 0x4660f4d | 639/709 | 633/633 |
| ExtraAgent | 0x3be99b0..0x3be9cb5 | 0x4666d9f | 695/773 | 689/689 |

The .text E8 candidate scan finds one reference per start and the RELATIVE
scan finds no pointer to either start. Other indirect callers remain possible.
Depth increment checks for u64::MAX before the first output byte. The 0x7b
write and capacity slow path precede the optional time test. Only ExtraAgent
loads a length at input +0x10 before that write. Zero skips n. Otherwise the
key at 0x7b9b11 goes to 0x4663600. The time dword at +0 (MainAgent) or
+0x18 (ExtraAgent) skips v when zero. Otherwise 0x46576f0 receives the
one-byte key at 0x7ba88c. An error skips the next key. Key a at 0x7b9b35
goes through 0x4713ba0, followed on success by the address encoder at
0x3ee7590. The final overflow calls use locations in serde_json/src/ser.rs
at line 2022 column 9 and line 2032 column 9. The internal error path cites
line 664 column 42. census.json records the target helper extents, slots,
literal content, panic coordinates, raw unwind bytes, both body hashes,
masks and all raw differences.

## Inference and comparison

The caller and field writes support Serialize with a pretty JSON formatter.
The earlier derive produced the right lengths but kept the Option
discriminant live across the opening brace. lib.rs uses SerializeStruct
and outlined count helpers. The count is one for a plus one for each
present optional field. Supplying only the optional time to the count
helper and adding a nonempty-name predicate separately still yielded
a different brace write (LEA versus INC) and loop padding in ExtraAgent.
Passing the name length into its count helper reproduces both sequences.
The optimizer eliminates the count calls for these JSON instances.
This is a source hypothesis, without a claim about original syntax.

Both builds agree on STT_FUNC bytes, FDE and relocation records. All 1,322
bytes outside the 40 four-byte fields agree, including alignment padding.
Each field comes from probe .rela.text with addend -4. Seventeen PLT32
calls, thirteen PC32 data references and ten GOTPCREL fields are checked
against both linked images. The latter include memcpy via GLOB_DAT and
four RELATIVE slots per body. Shared destinations must remain shared,
and the n and v entry writers must stay distinct. Panic paths have different
prefixes, so only crate, file suffix and line/column are required to agree.
Both CIE comparisons are exact. The FDEs match outside the CIE and initial-PC
pointers (bytes 4 through 11), with no LSDA. Flipping one bit per byte
rejects all 1,482 mutations through comparison or destination checks.
Four one-byte size changes fail. See offline.log.

## Gaps

The hex adapter, recursive callee graph, exact path strings, imported
memcpy implementation and linked layout are outside the matches. There
is no observed vtable edge here. No full-component denominator, behavior
equivalence or gate change is claimed. Next compare the n and v entry
writers and follow the two caller map paths beyond their direct references.
