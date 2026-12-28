# RE-010 #3912 · HIP3 deployment names and margin table IDs

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b86cd185f32. Static code comparison and interpreted instructions.
No captured program ran.

## Which identifiers select a perpDeploy action?

[Ten visitors](offline.log) return the same 18 ordinals, from
registerAsset (0) to star (17). Five pairs share three diagnostic arrays
at 0x643ef28, 0x64687c8 and 0x64a2fd8. Each pair has a byte reader and
a string reader with the same error helper. The
[dex registry inventory](../RE-007-node115-dex-registry-binary-inventory/inventory.tsv)
and [R1 review](../RE-001-node115-ownership-rules/answers-round-3.tsv)
both assign these ten to action-wire. They compare the names of the
action variants. The arrays differ from the permission enum, which has
no registerAsset2 entry.

[verify.py](verify.py) checks each string pointer, length and spelling
and all 200 jump slots for lengths 4 through 23. The 6,390 trials cover
every valid name, prefixes, one-bit changes, appended NUL, ASCII bytes
and names from other enums. The shared interpreter hooks borrow ASCII
for lossy conversion and check the unknown key and its table before
returning a synthetic error. The original compiler records reproduce
all 19,132 bytes after placing 125 four-byte operands at observed
destinations. Each operand fails a one-bit control. No masks. All ten
frame records match. The registry retains the placed sources. These
were ten undecided functions in the action-wire inventory and already
counted as matches in dex-registry.

## Signed body differences

[forms.py](forms.py) starts with case 1 of each selector in the
[writer records](../RE-005-node115-perp-wire/records.tsv). It checks
the compact and named payloads through the reader at 0x38d96c0 and
compares both writers and a second read of the compact form. Of
[842 distinct inputs](forms.tsv), 353 succeed and 489 give error 0xc0.
All 18 selectors accept fixstr, str8/16/32, bin8/16/32, positive fixint,
u8 and u64 ordinals. Signed integers, u16 and u32 keys fail. The old
Rust reader first diverged at a binary setOracle key.

The original setMarginTableIds writer example has a zero ID. The
reader rejects it. The positive selector cases use one and the original
is retained as a negative control. Both registration forms and the
update require IDs in 1..=4294967295. Positive signed encodings of the
ID work. A coin map or an array of two-element pairs writes back as
sorted pairs. Duplicate coins fail in both containers. A binary UTF-8
coin becomes text. A trailing nil after a complete update is outside
the frame.

[SignedBody](../../../src/action-wire/src/user/body.rs) now normalizes
the selectors and applies these ID and map rules. The low-level
structured writer retains its synthetic zero fixture. The
[regression test](../../../src/action-wire/tests/written_bodies_115.rs)
compares both output forms and rejections. This covers representative
payloads for the other variants. Wider payload acceptance, float
conversion (the interpreter stopped at 0x3b674bf on a float32 ID),
non-ASCII lossy error conversion, independent linking and helper
identity remain open. No gate change.

## Reproduce from the root

~~~sh
p=research/work-items/RE-010-i3912-hip3-deploy-names-115
python3 -B "$p/verify.py" | diff - "$p/offline.log"
python3 -B "$p/forms.py" | diff - "$p/forms.log"
(cd "$p" && sha256sum --quiet -c MANIFEST.sha256)
cargo +1.95.0 test --manifest-path src/action-wire/Cargo.toml --locked --offline
~~~
