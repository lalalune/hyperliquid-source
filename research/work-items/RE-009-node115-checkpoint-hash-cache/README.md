# RE-009 · EVM checkpoint cache selection and refresh

Linux x86-64 node #115, `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree based on `043140db1f03cf49f10d462436a5f385ad28abb3`.

The [cache implementation](../../../src/node115-db/checkpoint-hash/cache.rs)
connects the [row scans](../RE-009-node115-checkpoint-hash-batches/README.md)
to the normal-return loader paths in [RE-011](../RE-011-evm-db-checkpoint-hashes-115/README.md).
The [probe](probe.rs) operates on a synthetic RocksDB checkpoint. It uses
DbHome for the filename. The caller supplies the file input, rebuild and save.
The existing [compact writer](../RE-017-node115-native-lthash-sidecar/README.md)
continues to support its callers.

## Static findings

At 0x38c2718 and 0x38c25be, both format references select 0x44f3c9,
including the suffix `/lt_hashes.json`. The three-byte extension comparisons
use `rmp` at 0x7c95c0 and 0x4659e5. For the selected JSON filename,
the read at 0x422e8ea resolves through 0x64e09c0 to 0x5ca4940.
This is the previously matched Rust read_to_string helper. Its call at
0x5ca4c25 resolves to 0x16815e0, the UTF-8 check. The failure arm
sets the error flag at 0x5ca4c44. A reader accepting arbitrary file bytes
solely because the hash visitor accepts a byte slice would admit invalid
input. The reconstruction checks the entire document first.

0x422e97a calls 0x3ef1790, which reaches 0x411f770. The outer and
inner (0x40833f0) parsers each branch on 0x5b and 0x7b. Both the
three positional record calls and three named calls are checked.
In positional order, each record has two integer parses and a hash,
through 0x36c5fa0 to 0x3fd2880. The named hash uses 0x3fd2880
directly. The array path tests the next element, admits numeric tags
1 and 2 only below 256 in 0x3f86140, checks the 2048-byte loop and
calls the closing parser. The quoted path uses 0x5c56f10, scanning
for quotes and backslashes. The comparison at 0x3fd2af2 is against
2048 decoded bytes. Nothing on that path converts hexadecimal text.
The trailing mask 0x100002600, guarded by a maximum byte of 32,
admits exactly tab, LF, CR and space.

At 0x38c2756, the tag-1 path initializes one absent option and copies
it twice (0x818 bytes). The success arm places three 0x810-byte
records in present options. Both paths reach the constructors for
kinds 26, 27 and 28. Each present record bypasses its iterator.
Consequently even an internally stale but well-formed triple is
selected together. No comparison with database contents occurs here.

The call at 0x38c292d precedes the 0x1b20-byte aggregate copy. The
helper gathers three records from +0xf8, +0xa00 and +0x1308 and
calls 0x422f030. On a nonzero return it calls the first virtual slot
and returns normally after cleanup. The local API preserves a separate
diagnostic save result. A failed iterator aborts reconstruction in
the local API. This does not establish native failure or unwind parity.

## Writer bytes

The writer sets up a 128-byte buffer. Its formatter at 0x422f1cd
uses two spaces at 0x7c809e and a zero nesting level. The outer
writer at 0x38c2230 emits colon-space (0x203a) before each record.
The inner writer at 0x36c5cf0 takes counters from +0x800 and +0x808,
then the payload at zero. 0x46545c0 passes length 0x800 to 0x4670ae0.
The first element receives LF at 0x4670b81, subsequent elements
comma-LF at 0x4670c04. The copy loop at 0x4670ba0 repeats the indent
at the current nesting level. A final LF precedes the closing indentation
and bracket. 0x38c2478 emits the outer closing brace. The success path
uses the buffer length without adding a trailing LF. This supports
serde_json pretty serialization. An initial compact prototype gave
22,099 bytes on the probe. The recovered formatting yields 65,198.

## Machine comparisons

[Records](records.json) and [raw rebuilt bytes](rebuilt.hex) retain
all eight comparisons, including failures. Addresses come from exact
FDEs. Only four-byte -4 PC32, PLT32 and GOTPCREL fields are masked
on equal-length bodies. The [verifier](verify_cache.py) checks the
references against literals, imported and internal symbol roles, GOT
targets and panic locations. Published serde_json 1.0.157 and the
vendor path share ser.rs coordinates 664:42, 2022:9 and 2032:9.
The source path differs. Other releases also share those coordinates.

| Role | Address | Target bytes | Built bytes | Equal raw | Equal after relocation |
| --- | --- | ---: | ---: | ---: | ---: |
| JSON end check | 0x3ef1790 | 277 | 277 | 260 | 277 |
| Outer reader | 0x411f770 | 2989 | 2699 | — | — |
| Record reader | 0x40833f0 | 2972 | 2657 | — | — |
| Byte reader | 0x3fd2880 | 1089 | 1085 | — | — |
| Record serializer | 0x36c5cf0 | 555 | 555 | 494 | 555 |
| Numeric entry | 0x4648c20 | 258 | 275 | — | — |
| Byte entry | 0x46545c0 | 151 | 151 | 129 | 151 |
| Byte array writer | 0x4670ae0 | 943 | 920 | — | — |

Only 0x46545c0 adds a window, attributed to serde_core 1.0.228
as a dependency. The end check and record serializer are already
registered. A first derive using remote field wrappers emitted a
572-byte record serializer and a 353-byte end check. A dedicated
byte type with serialize_bytes and deserialize_bytes and directly
derived wire structs recovered both bodies. Rebuilding the batch
packet after the new dependency changed symbol suffixes and an
anonymous location index. Raw bytes and relocation fields reproduced.

## Evidence

Change types: non-ui

Test results: Rust 1.95.0, Linux x86-64, release ThinLTO, overflow
checks, saved objects, GNU nm and Capstone 5.0.7. Two build directories
passed six [cache tests](../../../src/node115-db/checkpoint-hash/tests/cache.rs)
and four batch tests in debug and release. The verifier decodes 29
complete FDEs, rejects 175 changes to calls, instructions and literals
and rejects entry corruption in each of three matched functions.

Proof of change: Missing input and a single missing field each produced
three prefix seeks. Valid input and a stale triple produced zero.
All seven probe cases attempted one save. Write denial kept the
selected values, and a later successful refresh restored the expected
file. Independent checks cover every possible trailing byte, named and
positional forms, all six missing and duplicate fields, escaped bytes,
non-UTF-8 input, array widths, u8 and u64 boundaries, and exact whitespace.

Runtime logs: [Offline test, RocksDB and comparison output](validation.txt).
The binary was only read statically. These tests do not prove the whole
JSON grammar, native file durability, all historical formats, checkpoint
authenticity, chain-state equivalence or complete component identity.

With dependencies cached, run from the repository root

```sh
set -e
p=research/work-items/RE-009-node115-checkpoint-hash-cache
bash "$p/check.sh"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
