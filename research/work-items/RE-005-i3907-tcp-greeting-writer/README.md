# RE-005 · Node #115 TCP greeting writer at 0x2cd8270

[Serialization #3907](https://github.com/lalalune/hyperliquid-source/issues/3907)
asks which value the writer takes and whether it can be rebuilt. This packet
matches **one new function, 248 of 248 bytes after three ELF relocations**.
The compiled Rust uses the repository's [TcpGreeting](../../../src/net-utils/src/gossip/greeting.rs)
and [EncodeError](../../../src/bincode-fork/src/error.rs).

- Target Linux x86-64 hl-node #115, `artifacts/node/115/hl-node`, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
- Source and evidence baseline `1ec1bfc5f6fec5606eddc98d82068341297a706e`.
  All addresses are linked ELF virtual addresses, ends exclusive.
- Scope is the three-byte gossip greeting serializer. The surrounding
  transport, the allocator and the complete node remain outside this claim.
  No gate change. New code and evidence use the repository's MIT license.

## From the caller to the three stores

The [two-pass caller](../RE-012-node115-greeting-two-pass/README.md) at
`0x232b9b0` reserves three bytes and passes the address of a borrowed
greeting slot. Its call at `0x232ba08` is `e8 63 c8 9a 00`. The next
instruction checks the low 32 bits of the result for 8. The writer occupies
`0x2cd8270..0x2cd8368` (FDE `0xd8bdd0`, CIE `0xca6ed8`).
The return at `0x2cd82d1` precedes three cold paths, all of which jump
back to the write sequence. They are included in the comparison.

The writer loads a pointer through RSI and appends its bytes 0 and 1,
then zero. RDX points to the encoder. The capacity, data pointer and length
are at +16, +24 and +32. Each store commits its length independently.
The final store to the result slot writes 8. The caller and
[discriminant evidence](../RE-001-i11360-w25-greeting-discriminant-boundaries/README.md)
support the interpretation `send_abci`, `BroadcastGroup`, `TcpId::Live`.
The load/store pattern by itself cannot establish those Rust type names.

The earlier [22-build attempt](../RE-005-i3907-greeting-writer-rebuild-attempt/README.md)
found no match. Its 257-byte version retained capacity across the first
store. In #115 the first check reads memory at `0x2cd8284`. The writer
reloads capacity into R9 at `0x2cd829d` and reuses it at `0x2cd82b0`.
[writer.rs](writer.rs) gives the first append a raw writer pointer behind
an exclusive safe entry point. A short mutable borrow for the remaining
tags carries the buffer base forward and refreshes it after each reserve.
This reproduces the reload and reuse with ordinary rustc code generation.
It is one source construction that works. The original borrow structure
and inlining decisions are unknown.

The [node-runtime inventory](../RE-012-node115-node-runtime-mapped-inventory/inventory.tsv)
lists this address from the peer queue source. The [ownership table](../RE-001-node115-function-owners/README.md)
calls it an inventory-only lead. Following #3907 and the earlier rebuild
attempt, this window is assigned to serialization. Its only output is a
greeting appended to the encoder. The catalogue therefore removes one
unmatched runtime lead and adds one matched serializer. It counts the
function once. Neither the inventory nor the gate records are edited.

## Placement and checks

| Complete function | Raw equal | Outside relocations | Placed equal | New windows |
| --- | ---: | ---: | ---: | ---: |
| TCP greeting writer | 236/248 | 236/236 | 248/248 | 1 |
| Shared reserve at `0x231e050` | 130/142 | 130/130 | 142/142 | 0 |

The [record](records.json) keeps both compiler sections before placement,
the relocation tuples, frame programs and digests. [verify.py](verify.py)
takes the reserve address from the existing [fixed-record comparison](../RE-005-ser-a-greeting-records/README.md)
and checks its other call sites at `0x2a014f9`, `0x2a01520` and `0x2a01547`.
The writer's three `R_X86_64_PLT32` fields at +0x7d, +0xa8 and +0xe1 name
that one local reserve symbol. Each receives the signed little-endian
value `destination - 4 - field VA`. [placed.bin](placed.bin) comes only
from the writer object and these bindings. There is no mask, padding,
truncation or copying of target bytes into the rebuild.

Reserve calls `finish_grow` at `0x231dc90` and uses two
`R_X86_64_GOTPCREL` fields for the error slot `0x64df498`, whose relative
relocation names `0x141e264`. The zero-sized and large-element reserve
instantiations keep the shared five-argument helper generic. Only its
byte path is used. The local `finish_grow` is **175 bytes versus 233**
in #115. Placement stops at the previously identified callee addresses.
Neither helper is registered again. Both compared functions have equal
ranges, CIE and CFA programs, no personality or LSDA, and no literal,
jump-table or vtable operands.

## Reproduce from the repository root

Use Linux x86-64, Python 3.12, GNU binutils and rustc 1.95.0. The verifier
builds the locked, vendored `src/net-utils` dependencies offline with
unwinding, then builds the probe with edition 2021, optimization level 3,
overflow checks and one codegen unit in two fresh directories under `work/`.
It checks that the tested rlib contains the object it compares. Only the new
Rust check runs. There is no execution of the capture or network traffic.

```sh
p=research/work-items/RE-005-i3907-tcp-greeting-writer
python3 -B research/work-items/RE-005-i3907-greeting-writer-rebuild-attempt/rebuild.py
python3 -B -u "$p/verify.py"
python3 -B tools/run_tests.py tests --only test_tcp_greeting_writer_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

[check.rs](check.rs) takes one successful allocator mode from the
[growth vectors](../RE-001-i11360-w14n7-greeting-growth/vectors.txt).
The 120 cases cover four flag/group pairs, six prefix lengths and zero
through four spare bytes. They compare the full buffer, capacity, length
and untouched configuration, then check the appended suffix in both
directions through the standard codec. The [controls](../../../tests/test_tcp_greeting_writer_115.py)
mutate the compiler object in memory, including the capacity checks, group
offset, live ID, tag, growth path, reserve instruction, relocation metadata
and unwind range. See the [offline log](offline.log).

The probe assumes initialized Rust values, a valid exclusive vector and
successful allocation. It does not test invalid bool/enum representations,
allocator failure or live framing. The next comparison is the allocation
backend behind `finish_grow` in the same build context.
