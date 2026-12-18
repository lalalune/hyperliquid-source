# RE-001 #3929 — pretty JSON variant tags from the dispatcher at 0x46b9320

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference fe3cb2e3e6. Foundation allocation, vendored-crates dependency.
Static comparison of ten empty-attribution s3 ledger entries. No gate change.

## Evidence

All addresses are ELF VAs in hex. Each extent is a separate 870-byte
.eh_frame FDE with no LSDA. The tail jumps are inside the single FDE
46b9320..46bae39, which branches through a table at 7d701c. The census
decodes the jumps from the caller start. It does not assume a mapping
between table indexes and enum discriminants.

| Start | Tail jump | Literal VA | Tag | Payload call destination |
|---|---|---|---|---|
|4593b70|46b99ca|7da30e|BB|46acb20|
|4594ab0|46ba4e8|7da324|PP|46c6c90|
|4594e20|46b955e|7da312|DD|46b68e0|
|4595190|46b9db4|7da31c|JJ|44a2560|
|4595d00|46ba38c|7da176|g|469d0c0|
|45972b0|46badde|7da341|fff|46b7e70|
|45996e0|46b9bcf|7da2ce|J|46af7d0|
|459a910|46ba483|7da227|H|44a8c70|
|459ac80|46ba4cd|7da2c6|x|4605470|
|459b860|46baa6a|7da326|QQ|46b2340|

At +253 the writer loads the literal address. The immediate at +261
gives its length. The call at +268 goes to 46708b0, the registered
format_escaped_str_contents. After writing the closing quote and
colon-space, the call at +341 passes the payload and serializer in
RDI and RSI. For x the order reverses. The callee 4605470 reads
indentation at [RDI+0x18]. The first build using a uniform payload ABI
missed bytes +337 and +340 for x. The independent write_x helper
models this ordering. All nine reserve calls in each function go to
43bd910. The memcpy loads use 64df508. The add/sub panic GOT slots
64df520 and 64df848 resolve to 1681da0 and 1681e40. Location records
6493878 and 6493848 point to z_vendor/serde_json/src/ser.rs lines
2022 and 2032, column 9, the PrettyFormatter object depth updates.

## Implementation and comparison

The independent add.rs wrapper specializes serde_json 1.0.154
serialize_newtype_variant for a borrowed Vec and a constant tag.
To keep the string formatter in the same codegen unit, census.py appends
this generic wrapper to a temporary copy of ser.rs and requests
inline(always) for serialize_str, serialize_newtype_variant and
format_escaped_str. These are probe conditions. Original inlining
attributes, build graph and payload types remain unknown. The pinned
vendor tree stays unchanged. src/main.rs gives each tag its own payload
method and takes each wrapper address. The compiler object must contain
ten distinct symbols with the corresponding tag section, payload
relocation and panic line/column. The payload fixtures use sample data.
Their nested contents and the dispatcher's semantics receive no credit.

census.json retains FDE pointers, hashes, differences, relocations and
destinations. bodies.bin contains unchanged post-ThinLTO sections.
Two clean builds produce ten complete matches outside 180 PC32, PLT32
and GOTPCREL fields, each four bytes with addend -4. 7,999/8,700 raw
bytes match and 7,980/7,980 non-relocation bytes match. Zero raw-equal
windows. Four distinct unlinked byte strings remain because the tag
length and argument order determine the code. Each interval and compiler
symbol occurs once. No target operand is filled into compiler output.
A one-bit code change fails comparison. A changed tag displacement
survives masking and fails destination validation. The Rust test checks
all ten external names and payload bounds 0 and u64::MAX.

## Reproduce

From the repository root with rustc 1.95.0, LLVM 22.1.2, Python 3.12,
Capstone 5.0.7 and pyelftools 0.33. The census instantiates Cargo.toml.in
under work/ with Cargo.lock, the RE-002-node115-json-pair-collect
allocator, itoa 1.0.11 and src/node-runtime/vendor. Locked offline builds
use x86_64-unknown-linux-gnu, opt-level 3, overflow checks, ThinLTO,
16 codegen units, save-temps and path remapping. Only independent tests
execute.

```sh
D=research/work-items/RE-001-node115-pretty-variant-tags
mkdir -p work
python3 "$D/census.py"
python3 "$D/register.py"
python3 tools/byte_window_overlaps.py
objdump -d -Mintel --start-address=0x459ac80 --stop-address=0x459afe6 artifacts/node/115/hl-node
make verify catalogue-check
```

Initial generation uses census.py --write, register.py --register and
make catalogue. The data paths differ between the vendor and the node.
Helper implementations, linker placement, unwind programs and complete
identity remain open. Next trace each dispatcher arm back through the
table and establish the payload field types.
