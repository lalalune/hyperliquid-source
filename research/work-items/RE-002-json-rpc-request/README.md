# RE-002 · JSON-RPC Request and the 0x1d78410 reader

Issues #11387 and #3929. Foundation, vendored-crates. Linux x86-64
node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 9a8b13e0d1. Static evidence for two complete functions.
The [order decoder study](../RE-008-fam-a-order-decoders/) identified a
Request candidate but its local draft was 31 bytes long. This comparison
uses the published jsonrpsee-types 0.26.1 Request and http 1.6.0 Extensions
directly. The original failed wave2 comparison remains pinned.

## Reproduce

From the Linux x86-64 repository root, with Cargo's locked registry inputs
cached and the versions in offline.log installed, use fresh build directories.

```sh
p=research/work-items/RE-002-json-rpc-request
bash "$p/build.sh" a
bash "$p/build.sh" b
python3 "$p/request.py"
python3 "$p/request.py" --replay
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The independent Rust consumer retains the Request reader, its Deserialize
and drop paths, and three other string readers. build.sh fixes the seed
workspace and allocator ABI, Cargo lock, vendored serde 1.0.229,
serde_json 1.0.152 with raw_value, preserve_order and unbounded_depth,
Rust 1.95.0, release opt-level 3, overflow checks, ThinLTO, eight codegen
units and remapped workspace prefix. Each offline build uses at most five
jobs. No probe or node execution. The capture used request.py --write.
Normal mode requires agreement across both builds and the saved objects'
extracted bytes and records. Replay uses those records and the target.

## Observations

Within the FDE starting at 0x2e38640, the direct call at 0x2e38853 reaches
the reader. Its field +81 calls the complete struct decoder. The object
relocation names that exact emitted function. Compare whole STT_FUNC
bodies from the same consumer CGU against the following node FDEs.

| VA, exclusive end | Bytes | Raw equal | Fixed equal | LSDA |
| --- | ---: | ---: | ---: | ---: |
| [0x1d78410,0x1d7857f) | 367 | 338 | 335/335 | 40 |
| [0x1f1ce50,0x1f1e18c) | 4924 | 4494 | 4472/4472 | 240 |

Only 8 and 113 four-byte ELF PC32, PLT32 or GOTPCREL fields respectively
are excluded. records.json preserves every field, target destination, raw
difference offset, CFI stream and LSDA. CFI agrees after discarding terminal
zero padding. One-byte shifts, an entry bit flip or withdrawing the first
relocation each break qualification. With four CGUs the reader still matches
but the decoder measures 4896 bytes. Without unbounded_depth, the decoder
measures 4916 and the same-length reader agrees at only 227/335 fixed bytes,
first diverging at +68. The number of CGUs is a sufficient build setting,
not uniquely determined by these observations.

The decoder addresses jsonrpc, id, method and params and both missing and
duplicate field format templates. The indirect descriptor at 0x6421de8
references "struct Request with 4 elements" at 0x5d337c. The two Expected
vtables at 0x6420058 and 0x6425ef0 have matching size/alignment and slot
+24 bindings to 0x5c4f180 and 0x2773010. These are placement checks only.
The three panic descriptors agree on serde_json/src/read.rs line 570
column 9 and de.rs lines 1838 and 1849 column 17. The node paths include
z_vendor and omit the release. Their prefixes and lengths differ from
the build's. No filename-length mask is applied to code.

## Scope and open evidence

The reader and struct decoder share the Request destructor at 0x1daff90.
The 80-byte result layout and the destructor's accesses at offsets 0, 24,
48 and 72 support optional raw params, method, Id and Extensions respectively.
Twelve same-object helpers including this destructor qualify at 4318/4625
raw and 4305/4305 fixed bytes. They receive no new coverage. The reader's
+252 and eleven decoder fields share peek_error at 0x1d75420, 102 bytes
in the node versus 207 here. See the [independent error constructor
comparison](../RE-002-node115-json-reader-error-copies-link/).

The paired compiler result supports the public Request specialization.
Remaining cross-object calls including Id handling, allocator and runtime
destinations, vtable method bodies, transitive data and exact dependency
versions are outside this match. No sysroot change or gate is requested.
Can a shared position_of_index restore the short peek_error in this build
while retaining the full decoder?
