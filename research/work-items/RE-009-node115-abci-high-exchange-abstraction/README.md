# RE-009 #3923 · Exchange ust abstraction field

ABCI upper partition, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `56ef59ef1b`. This packet adds only the two field
writers. The previously registered enum bodies are independent controls
for resolving both tail jumps.

## Evidence

Both Exchange writers emit the key `ust` and reach the same sequence
function `0x52b2230` from calls at `0x5480bbe` and `0x5481b6e`.
The two paths through that sequence are as follows.

| Sequence call | Row writer | Field call | Field FDE | Tail target |
|---|---|---|---|---|
| 0x52b24b6 | 0x54a8880 | 0x54a8c29 | 0x5675cd0..0x5675d2c | 0x4d93a20 |
| 0x52b262f | 0x54a8da0 | 0x54a91fb | 0x5673b90..0x5673c37 | 0x4d93c70 |

In map mode the direct writer sends one byte `a` at `0x929556`
to `0x57cf860`. The buffered writer emits fixstr(1) and 0x61 with
two reserve paths through `0x5963a10`. Both omit the key in array mode.
The same enum serializers occur under the spelled-out key `abstraction`
in `0x53cc5d0` and `0x53cbd50`, at calls `0x53cc7db` and
`0x53cbfb3`. The field name follows from this shared use.

Both serializers index signed 32-bit jumps from the table base.
The direct writer loads a one-byte string and the buffered writer
stores that byte after 0xa1. The dispatch order differs from code order.

| Index | Tag | Offset in direct FDE | Offset in buffered FDE |
|---|---|---|---|
| 0 | e | +0x27 | +0x1a |
| 1 | i | +0x4b | +0xd8 |
| 2 | z | +0x39 | +0x7c |
| 3 | u | +0x42 | +0xaa |
| 4 | p | +0x30 | +0x4b |

[verify.py](verify.py) resolves both native tables at `0x915198` and
`0x9151c0` and both compiled tables from the actual RIP operands.
Each compiled table slot must also have a PC32 relocation whose
symbol value plus addend minus slot address equals the displacement.
The verifier decodes all four tables to instruction boundaries and
checks the emitted tag in every arm.

## Comparison

| Native VA | Raw equal | Equal outside RELA | Treatment |
|---|---:|---:|---|
| 0x5675cd0 | 80/92 | 80/80 | new |
| 0x5673b90 | 157/167 | 155/155 | new |
| 0x4d93a20 | 99/127 | 99/99 | existing node115-i3912-ser-rmp0814-4d93a20 |
| 0x4d93c70 | 753/788 | 744/744 | existing node115-alt-action-serialize-4d93c70 |

New credit totals 259 bytes with 235/235 equal outside six four-byte
fields. One PC32 loads the direct key, three PLT32 calls reach the
string and reserve writers and two PLT32 tail jumps resolve to the
compared enum functions. Only the first two [records](records.json)
are registered. [bodies.bin](bodies.bin) retains untouched linked Rust
functions in table order. The four functions together reject 2,348 byte
mutations and 48 masked destination substitutions. The tests also swap
each table entry with its neighbor and corrupt each displacement.

The [probe](probe/src/main.rs) instantiates both rmp-serde writers via
the in-tree L1Map iterator. Taking the serializer function address in
the uncredited outer row keeps the borrowed enum ABI. Without it the
compiler passed the discriminant by value and generated 125- and
786-byte enum functions. The single-field row and u64 map key are
probe inputs. The full row layout, the meaning of each one-letter
tag, other helper bodies, data placement and unwind equivalence remain
open. No identity gate change.

## Replay

The [offline log](offline.log) covers two separate target directories
and empty Cargo homes, Rust 1.95.0 (59807616e), edition 2021, checked
overflow, ThinLTO, optimization level 3, 16 codegen units, jemallocator
0.6.0 and --emit-relocs. Use Python 3.12, pyelftools 0.33, Capstone
5.0.7, Cargo and a C toolchain. The capture is only read statically.

```sh
p=research/work-items/RE-009-node115-abci-high-exchange-abstraction
python3 -B "$p/verify.py"
CARGO_HOME="$(mktemp -d)" CARGO_TARGET_DIR="$PWD/work/test-abstraction" cargo test --offline --locked --manifest-path "$p/probe/Cargo.toml"
python3 -m unittest -v tests.test_abci_high_exchange_abstraction_115
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
