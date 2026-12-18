# RE-009 #3910 · Writing the archive transaction index

Storage, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference def114e978. Static only. All addresses below are ELF VAs.
One relocation-qualified writer, zero raw-equal bodies and no gate change.

## Evidence

The [archive reader](../RE-009-node115-archive-index/) assigns the first
table to EvmTxs (kind 21). On the [event route](../RE-004-event-route-115/),
0x5b57860 loads a word at +0x220 and pairs it with a zero-based index
stepping through 336-byte records. At 0x5b57973 the first table receives
a 32-byte key and a reference to this pair. The 1,967-byte store at
0x57c5120 tests the kind byte at +64. Below 23 it takes the compact
path. Otherwise a bit test against 0x1c800000 selects named mode for
23 and 26 through 28 among the 29 known kinds. The respective serializer
words at stack +176 are 0x400 and 0x1000400. Calls at 0x57c54f8 and
0x57c56b7 both enter [0x5b57740,0x5b57852), FDE 0xfd37b4.

There the byte at serializer +11 selects map or array of length two.
The first and second input words go to the unsigned writer in order.
Only named mode sends the literal slices at 0x93e70c and 0x93e2a0 to
the string writer. They read `blockNumber` and `index`. This establishes
the write order independently of the [read model](../../../src/node115-db/archive-block/index.rs).
It supports the inference that EvmTxs normally stores a compact pair.
The explicit names are present even though kind 21 bypasses both.
A failed marker, name or integer write propagates the error words.
Success produces the high-bit sentinel plus four at 0x5b57828.

## Implementation and comparison

[code.rs](code.rs) derives Serialize with camelCase field names. Two
fresh builds reproduce [offline.log](offline.log). The default ThinLTO
import limit gives 340 bytes. With the limit at 50 the entire STT_FUNC
is 274 bytes. 242 agree raw, including all 242 outside six PLT32 calls
and two PC32 names. Each is four bytes with addend −4. The verifier
checks the compiled literal payloads, repeated symbol bindings and
registered child hashes, then places each displacement as destination
minus field VA minus four. All 274 bytes agree after this use of
observed destinations. Only the original object body is registered.
The plain zR CIE and CFI agree, with no LSDA. No same-length indexed
FDE also fits. Shift, truncation, one bit per byte and eight redirected
operands fail equality. The independent tests cover both field formats,
integer width transitions through u64::MAX, truncated reads and every
short output capacity on a small record.

[census.json](census.json) retains both comparisons and the four unresolved
local helper objects. The map and array length writers at 0x57ce100 and
0x57ceba0 are each 444/735 compiled/native bytes, write_str at 0x57cf860
453/1201 and write_uint at 0x57d00b0 545/405. Existing dependency rows
identify the unsigned helper with rmp 0.8.15 and the other three with
0.8.14. This build uses 0.8.14 throughout. The call destinations do
not establish a production dependency version. No child credit.

## Reproduce

From the repository root on Linux x86-64 with rustc 1.95.0 (59807616e),
LLVM 22.1.2, GNU binutils 2.42, Python 3.12.3, Capstone 5.0.7 and
pyelftools 0.33. [build.sh](build.sh) uses the existing table-delete
lock with the checked offline bytes adjustment, serde 1.0.230 and
rmp-serde 1.3.0. The staticlib uses opt-level 3, overflow checks, 16
CGUs, ThinLTO and inline threshold 100. The allocator ABI is shared
with the root drop probe. Only the new Rust tests execute.

```sh
set -eu
p=research/work-items/RE-009-i3910-archive-lookup-writer
(cd "$p" && sha256sum -c MANIFEST.sha256)
for i in c d; do
    bash "$p/build.sh" work/look76$i
    python3 -B "$p/census.py" work/look76$i >work/look76$i.replay
    cmp "$p/offline.log" work/look76$i.replay
done
```

Initial capture added --write, then --register and make catalogue.
The store and event router are xrefs only. Their complete builds,
recursive linkage, persisted compatibility and the full storage
denominator remain open. Next compare the forwarding and cleanup
paths at 0x5b57860 and 0x5b222f0.
