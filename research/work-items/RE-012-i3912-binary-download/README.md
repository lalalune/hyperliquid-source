# RE-012: download, signature check and hash of a binary at 0x15a12e0

[#3912](https://github.com/lalalune/hyperliquid-source/issues/3912), component node-runtime.
Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static work only. The harness is compiled, never run. It contains no download or shell code.

## Result

| Function | Bytes | Raw equal | Outside fields | Fields | Frame, CIE, personality, LSDA |
| --- | ---: | ---: | ---: | ---: | --- |
| 0x15a12e0 | 3,393 | 3,087 | 3,049 of 3,049 | 86 | equal |

An ordinary `cargo build --release` of [the harness](harness/src/main.rs), without forced compiler
decisions. [Earlier work](../RE-001-node115-foundation-curl-wait/) had checked some calls of this
function and left the body open.

## What the function does

1. Without the value at +0 of the release record, the index at +0x120 must exceed the previous one.
   Otherwise the error is `download index did not increase: {} <= {}`.
2. It prints `downloading new binary` with the chain, the index and the previous index.
3. The path is `/tmp/binary_download_<name>.unverified`, with the name from 0x1501360. A guard removes the
   file when it is dropped.
4. 0x15a3800 downloads the source at +0x10 to this path. With the flag at +0x128 the function also
   fetches `<url>.asc` to `<path>.asc` and passes `gpg --verify <asc> <path>` to the retry at 0x1561970.
5. 0x15b8b50 hashes the file. With tag 0 at +0x129 the hash must equal the 32 bytes after the tag,
   or the error is `binary hash mismatch`. With tag 1 the hash is returned unchecked.
6. The result holds both guards, the hash and, at +0x50, whether the hash was checked.

## What the source form decides

| Change from the harness | Bytes | Observation |
| --- | ---: | --- |
| none | 3,393 | equal |
| index check written in the function body | 3,422 | the previous index has one stack slot, the node has two |
| `!(index > prev \|\| allow_any.is_some())` | 3,400 | `cmp` and `setne` for the option, the node has `or` with its tag byte |
| `matches!(expected, Hash(_))` for the last field in place of the tuple | 3,394 | the tag is masked with `and` first |
| hash step of the unchecked arm in a function of its own | 3,369 | its result shares another stack slot |
| command built from the text in one literal | 3,377 | one copy of 24 bytes less |
| program name as `&'static str` | 3,393 | code equal, but the state of the lazy static is at +0x10, the node has it at +0x18 |

The last row is caught only by the check of the static's offsets. The node keeps a `String` there,
as 0x15689d0 returns one.

## Check

[check.py](check.py) compares every byte outside the relocation fields and the complete unwind record.
It resolves each field and compares what it names: strings and doubles by content, the Location by
file, line and column, the closure vtable by drop, size and alignment, the lazy static by its offsets and
initial state. Each callee has one address and each address one callee. The body of 20 of the 26 callees
compiled here equals the node body outside its own fields. The other six stand for functions compared
elsewhere, or have users in the node that the harness lacks. [offline.log](offline.log) lists them.

Controls: 66 changed bytes, exchanged callees and changed operands are all rejected.

```sh
P=research/work-items/RE-012-i3912-binary-download
python3 -B $P/check.py --build work/download-a | diff - $P/offline.log
python3 -B $P/check.py | diff - $P/offline.log
python3 -B -m unittest discover -s tests -p test_binary_download_115.py
```

Two builds in new directories gave the same bytes. Needs Rust 1.95.0 and the locked crates in the
Cargo cache.

## Limits

Names of types, fields and functions are inferred, except the texts. The two optional signed records
at +0x30 and +0xa8 are only dropped here, so the type of their 72-byte items is unknown. The meaning of
the option at +0, of mode byte 2 and of the four request payloads is unknown. The function has one
caller, 0x5a35f50, through slot 0x64e1440. Placement of relocated operands in a whole ELF is not
claimed. No gate changes.
