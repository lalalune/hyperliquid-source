# RE-011 · #3918 · System request encoding and transaction cleanup

Component `evm`. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `7f21f18d2f99514a8d8d5c84635931ecb883bada`.
Two complete FDE comparisons use independent Rust with public Alloy and
jemalloc dependencies. The encoder is application behavior. The destructor
is compiler-generated `rust-core` code. No gate change is requested.

| ELF range, end excluded | Instructions | Raw equal | RELA fields | Equal outside relocations |
| --- | ---: | ---: | ---: | ---: |
| `0x38c0510..0x38c1033` | 593 | 2,647 / 2,851 | 52 | 2,643 / 2,643 |
| `0x43566c0..0x4356a47` | 227 | 839 / 903 | 16 | 839 / 839 |

## What the encoder does

At `0x434ca7b` the enclosing function `0x434bda0` calls the encoder
with a tagged input and output pointer. `0x434cacb` passes the result to
`0x4344040`. The [earlier fixed-path analysis](../RE-011-node115-i3918-b/README.md)
identified both fixed cases. The new compiler comparison includes the
third case, its dynamic ABI data, allocations, checked length arithmetic,
cleanup and error paths. See the [complete native disassembly](../RE-011-i3918-system-install-115/native.tsv).
Names below are inferred. Byte offsets are decimal from the tagged input,
including the initial eight-byte tag area.

| Output | Native | ERC-20 without destination | ERC-20 with destination |
| --- | --- | --- | --- |
| `+0` vector | empty | `a9059cbb` and two words | `6ddde35e` and six heads plus dynamic bytes |
| `+24` gas | 30,000 | 200,000 | input +112 |
| `+32` value | input +8, 32 bytes | zero | zero |
| `+64` caller | twenty `22` bytes | input +136 | input +136 |
| `+84` destination | input +40 | input +156 | input +156 |
| `+104` kind | 0 | 1 | 2 |

The tag comparison at `0x38c0524` selects the token path for 1.
`0x38c0591..0x38c0598` tests input +48. A null pointer leads to a
68-byte call containing the user at +176 and the amount at +8.
Otherwise `0x38c05f2` clones the bytes through the table at +48, using
pointer +56, length +64 and state +72. `0x38c0dbb` invokes the release
operation through table offset 32. The dynamic call stores its selector
at `0x38c0869`. Its ABI words, in order, are the user address, recipient
bytes32 from +80, destination chain u32 from +128, amount U256, nonce u64
from +120 and the byte offset 192. The tail is one length word then the
payload right-padded to 32 bytes. Thus an empty but present destination
produces 228 bytes. Gas and the input token index at +40 are absent from
the encoded words. The Solidity method name is unknown.

The [token serializer](../RE-011-i3918-evm-l1-to-evm-erc20-serializers-115/)
and [destination serializer](../RE-011-i3918-evm-destination-call-write-serializers-115/)
supply the field-name and width evidence. `src/main.rs` uses public
`alloy-sol-types` 1.6.1 encoder and token operations. The dynamic path
supplies every head and tail explicitly. No Solidity method signature
or generated binding is assumed. Layout assertions cover the 200-byte
tagged input, 88-byte destination and 112-byte output and field offsets.

## Why a different function cleans up a transaction row

The caller's cleanup sites at `0x434ce85`, `0x434cecb` and `0x434cf3f`
all lead to `0x43566c0`. Three calls through `0x64e22c8` lead to the
[transaction wire conversion](../RE-011-node115-evm-tx-wire-176b400/README.md).
`src/bin/system_row.rs` models the five wire variants, optional receipt and
optional explicit sender. Field and ownership evidence also comes from
`src/node115-db/archive-block/wire.rs`, `src/evm-rpc/src/system_tx.rs` and
the [authorization conversion](../RE-011-node115-evm-auth-list-wire-1769260/README.md).
The compiled layout uses 288-byte rows,
a 224-byte transaction, optional receipt at +224 and sender at +264. The
last field is inferred from other readers. It has no destruction cost.

The signed 32-bit entries at `0x7c9ca8` resolve to `0x43566eb`,
`0x43567f8`, `0x4356707` and `0x435675e` for tags 0 through 3.
`0x43566d5` branches to `0x4356876` for the fifth variant.
The code iterates 48-byte access-list entries with 32-byte keys,
releases 32-byte blob hashes or 128-byte authorization entries when
present, then releases the transaction's input bytes via vtable +32.
The optional receipt tests the minimum signed capacity niche at +224.
Each 80-byte log owns 32-byte topics and a byte buffer. The cleanup
block calls `0x4354570` for a receipt and `0x3d8e8d0` for a log.

## Comparison and controls

`verify.py` checks the ELF digest, `.eh_frame` extents and the whole
compiler `STT_FUNC` in each unlinked object. `bodies.bin` holds the
unmodified compiler sections. `records.json` preserves raw difference
offsets, all source relocation symbols, addends, offsets, resolved target
addresses, branch operands and dynamic-call sites. Each mask covers
exactly one four-byte compiler `PC32`, `PLT32` or `GOTPCREL` relocation
with addend -4 and zero operand. All direct-call and RIP-relative fields
must be accounted for. The replay checks ELF relative slots, dynamic
imports, the unwind PLT entry, literal bytes, panic location metadata
and the row jump table, including the four object RELA addends.
Displacement fields are never inserted into the candidate bytes.

The encoder's 52 fields include the `0x22` literal and the message
`no current suffix offset`. Four distinct Alloy source locations agree
after removing path prefixes. One location differs at two references.
The model's checked size multiplication lives in `src/main.rs:35:23`
and the original refers to `alloy-sol-types/src/types/function.rs:59:9`.
Both are checked explicitly. Dynamic vtable targets and general allocator
or unwind semantics remain open. Recompiled nested drop functions for
`Encoder` (`0x38fa050`, 56 bytes), `Option<Receipt>` (`0x4354570`, 220 bytes)
and `Log` (`0x3d8e8d0`, 57 bytes) match outside their object relocations.
They were already registered and receive no new credit.

Earlier candidates illustrate the sensitivity of the result. A generic
tuple encoder left part of the operation out of line. A 2,854-byte
explicit encoding moved an error block ahead of reserve calls. Applying
the offset update at every head restored the cold-path order. A direct
single-unit row compile yielded a 681-byte or 876-byte destructor. ThinLTO
with three units restored the 903-byte extent and all 839 bytes outside
relocation fields. The public `SignedAuthorization` materializes the input
to the conversion. Its size failed the 128-byte assertion. The model
instead uses the flat output fields of `SignedAuthorizationWire`.

Each compiler object was rebuilt twice with package artifacts cleaned
between builds, retaining cached dependencies. The object pairs agree
byte for byte. Negative rebuilds change the native gas to 30,001 and the
dynamic selector's final byte to `5f`, producing differences at +493
and +862. A 64-byte authorization element changes the shift at +590.
`controls.bin` retains these compiler bodies. Each of the 3,754 possible
single-byte XOR-1 mutations also fails either the unmasked comparison or
the exact target-address check.

Three encoder tests cover 3 native values, two token markers without
a destination, and 96 combinations of payload length, destination fields
and token marker. Expected bytes are built separately from raw words.
A fourth test uses synthetic owned byte buffers and counts releases for
all five row variants with absent, empty and populated receipts.

## Reproduction

From the repository root, use Python 3.12, Capstone 5.0.7, pyelftools
0.33, Linux x86-64, Rust 1.95.0 `59807616e` with LLVM 22.1.2,
GNU binutils 2.42 and the cached locked crates. The first command
replays the stored bytes without compiling. The full run creates
a scratch directory and compiles only the independent packet code.

```sh
p=research/work-items/RE-011-i3918-system-transfer-115
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
work=$(mktemp -d)
bash "$p/build.sh" "$work"
python3 -B "$p/verify.py" --objects "$work"
```

`build.sh` records the exact Cargo invocations. The release settings are
level 3, overflow checks, ThinLTO, three codegen units and saved compiler
temporaries. `sg.sh` sets `-Zshare-generics=yes` only on the probe library
using crate-scoped `RUSTC_BOOTSTRAP`. That library's `push_word` is also
used by the independent expected-data builder. Sharing the generic
`Vec<B256>` growth routine yields the observed seven GOT-based references
to `0x64df8e0`. This is a controlled compilation choice. The original
crate layout and compiler options are unknown. `offline.log` contains
input hashes, two builds, the tests, controls and Linux comparison output.
The captured node and its runtimes were never executed. These results
do not establish whole-node, helper, LSDA or linked-image equivalence.
The next question is the 112-byte request collection at `0x3d6bc30`.
