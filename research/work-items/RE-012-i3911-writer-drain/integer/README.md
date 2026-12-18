# RE-012 #3911 | Can the delay drain use the native integer field writer?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference b911b79cf6 plus the sibling [lazy file build](../lazy/build.py).
Static ELF VAs. The [integer entry](../../RE-002-node115-json-map-entry-integers-link/README.md)
and [number writer](../../RE-002-node115-json-bytes-number-link/README.md)
already have dependency comparisons. This packet tests integration with
the transport drain and claims no additional registry or gate credit.

## Observations

The [sequence checker](../sequence/check.py) follows the drain at
0x47718a0 through frame 0x47744e0 and sequence 0x4776230 to the 326-byte
payload at 0x4771750. The key at 0x7e1447 is n. Field +76 selects
[0x4777ad0, 0x4777cbc). The next two keys, total and max, both select
0x47781a0. The first writer calls the same escape helper at 0x4778320
as the sequence and shares its reserve at 0x4787e90 on five edges.
It passes the value and a stack buffer to [0x4779320, 0x4779462)
at 0x4777b82. The returned pointer and length feed a conditional
copy through 0x64df508. The callee references 0x7e17d6 three times.
All 100 decimal pairs from 00 through 99 agree in the two images.
Two arithmetic failure edges use the same location at 0x6496c90
but distinct subtraction and addition panic slots.

## Reconstruction and comparison

The [builder](build.py) retains the generic cleanup module's address
of itoa::Buffer::format for u64 through an extra compile-only generic
function instantiated for Delay. This changes which code shares the
integer writer. It leaves the payload source unchanged. The extra
root is an experiment, with no inference about the original crate graph.
The linked itoa 1.0.11 and serde_json 1.0.152 come from the same locked
net-utils build. The fixed parent command cannot import itoa directly
(rustc E0463), so this build supplies the existing rlib via --extern
for the seven-unit report crate. It reuses the two-unit location library
and relinks the same 16-unit ThinLTO driver with --emit-relocs.

The [records](records.json) include the earlier 806-byte baseline.
The new links both keep the 1,305-byte drain, 791-byte frame, 2,988-byte
sequence, split timestamp and flush comparisons. The earlier size gap
for n closes in both. The new FDEs and compiler symbols agree in extent.

| Target | Bytes | Raw equal | Equal outside fields | Fields |
| --- | ---: | ---: | ---: | ---: |
| 0x4777ad0 | 492 | 452 | 448/448 | 11 |
| 0x4779320 | 322 | 294 | 294/294 | 7 |

The [checker](check.py) validates all four-byte PC32, PLT32 and
GOTPCREL operands from .rela.text, including the section-relative
addends for the decimal pairs and itoa site. The two source locations
are compared by suffix, line and column. The linked paths include crate
versions and differ from the original vendor paths. The serializer site
is ser.rs line 641 column 42. The itoa site is lib.rs line 224 column 1.
Both CFI programs agree under the parent's displacement handling and
neither body has an LSDA. The [offline log](offline.log) includes
inherited flush results outside these totals. Both one-byte length
changes per body and a low-bit flip at every byte position are rejected.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, LLVM 22.1.2,
Python 3.12 and GNU objdump 2.42. The captured node and all linked
drivers remain unexecuted.

~~~sh
p=research/work-items/RE-012-i3911-writer-drain
export CARGO_NET_OFFLINE=true CARGO_BUILD_JOBS=3
sha256sum artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4777ad0 --stop-address=0x4777cbc artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x4779320 --stop-address=0x4779462 artifacts/node/115/hl-node
python3 -B "$p/lazy/build.py"
python3 -B "$p/integer/build.py"
python3 -B "$p/integer/check.py" >work/drain-integer.log
diff -u "$p/integer/offline.log" work/drain-integer.log
(cd "$p/integer" && sha256sum -c MANIFEST.sha256)
~~~

## Remaining gaps

The three panic slots resolve to the expected symbols. Their bodies,
the runtime copy and final link placement remain outside this claim.
The floating-point entry is still 610 bytes against 384. Next separate
its 0x4774eb0 serialization tail without losing the integer call.
