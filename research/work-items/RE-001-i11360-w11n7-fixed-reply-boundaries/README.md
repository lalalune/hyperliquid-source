# RE-001 / #11360 / #3929: fixed greeting reply, two-pass boundaries

Worker 7; serialization / transport. Sole target: Linux x86-64 hl-node #115,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline and coordinator snapshot: `d448906aa` (full IDs in validation.json).
All new files stay in this packet; new code and analysis are MIT.

## Bounded question and prior work

Do the fixed-record reply's sizing and writing passes agree, including the
partially advanced size counter when overflow stops encoding?

The selected previously untested behavioral sites are the three fixed-record
size guards at `0x5b3e365`, `0x5b3e3bf`, and `0x5b3e415`. A focused search of
existing Python, Rust and Markdown found no explicit tests for those addresses.
This is **new interpreted boundary evidence**, not discovery of new functions
or a repeat claim for the already reconstructed field layout. The prior
[size-record encoders](../RE-005-node115-serialization-size-record-encoders/README.md)
and [Vec writer twins](../RE-005-node115-serialization-vec-writer-twins/README.md)
compare compiled bodies and use stand-ins for callees. This packet replaces
that assumption for the two scalar helpers on its selected paths with actual
instruction interpretation, comparing a new independent Rust semantic model.
It is unrelated to the worker's earlier RPC cleanup-slot packet.

## Observations

All addresses are ELF virtual addresses; ends are exclusive. `results.json`
pins full FDE hashes and exact call bytes; `disassembly.txt` retains full raw
GNU disassembly of the four interpreted functions. No normalization is used.

| Complete FDE | Role on measured path |
| --- | --- |
| `0x5b3e300..0x5b3e46a` | Size fixed triple; caller `0x58203ad` inside greeting sizing function `0x58200f0` |
| `0x5b3e0b0..0x5b3e2f9` | Write fixed triple; caller `0x5820793` inside greeting writer `0x5820410` |
| `0x5822b90..0x5822c44` | Actual scalar size helper, six calls per completed triple |
| `0x5822910..0x5822b90` | Actual scalar writer, six calls per completed triple |

Each record has stride 0x810. Words at +0x800 and +0x808 precede its 2048
literal bytes on the wire. This known layout is a premise checked again by
nonuniform synthetic fixtures, not credited as a new recovery. The outer
nested fixed variant's framing and selection are prior evidence; this packet
checks both direct greeting caller edges, not the entire outer dispatch.

The new comparisons establish that the size pass preserves every completed
counter increment when it reaches overflow. An extended scalar charges its
one-byte marker **before** checking its 2/4/8-byte payload charge. For example,
starting at `u64::MAX - 1` with first word 251 leaves the counter at `u64::MAX`
when the payload charge overflows. A failed fixed-block charge leaves its two
preceding scalar charges intact. Each block permits a counter of
`u64::MAX - 2048`, but rejects `u64::MAX - 2047` before adding 2048.
The Rust adapter returns `Err(())` at that endpoint; the target calls a
nonreturning routine through slot `0x64df520`. Panic internals are not modeled.

Writer free capacity 2047 enters reserve before the corresponding block copy;
2048 allows it. At the next scalar it may reserve again. The replay records
that distinction at each of the three blocks, including partial output length
and reserve arguments. It stops at reserve: successful allocation, allocation
failure and subsequent growth are not inferred from this test.

## Independent Rust and differential checks

`model.rs` has complete semantic `measure_fixed` and `append_fixed` functions
for the fixed triple, standard-library only. It does not reproduce private
source, target machine code, ABI layout or allocator behavior. There is no
invented Cargo dependency graph. `rustc +1.95.0`, edition 2021, overflow checks
on, opt-level 0 and 3 build independent temporary programs inside this packet.
Their stdout must agree, then every row is compared to authenticated target
instructions through the existing MIT `tools/x86_115.py` interpreter.

- 560 comparisons: 48 exact payload/prefix comparisons and 512 counter cases.
  Eight scalar boundary values (0, 250, 251, 65535, 65536, 2^32-1, 2^32,
  u64::MAX), uniform and mixed records, and prefixes of length 0/1/17.
  Counter starts surround every marker, tail and fixed-block cumulative charge.
- Six capacity controls distinguish 2047/2048 remaining bytes at each block.
- Ten mutations must change the measured result: three fixed-size additions,
  three shortened copies, three overflow equality conditions, and a word offset.
  Mutations affect only interpreter memory, never the input ELF.

Actual target scalar helpers are interpreted. `memcpy` is a byte-copy callback;
its ELF import is checked as symbol 7, relocation type 6 at `0x64df508`.
The overflow endpoint's RELATIVE relocation and addend are checked separately.
Both slots receive distinct synthetic interpreter addresses. Reserve at
`0x5963a10` records arguments and halts. Neither a target allocator nor target
panic/unwind implementation is executed. These explicit endpoints do not
establish helper closure for the full node.

## Reproduce and validation

From repository root in the authorized Linux checkout:

```sh
python3 -B research/work-items/RE-001-i11360-w11n7-fixed-reply-boundaries/replay.py
(cd research/work-items/RE-001-i11360-w11n7-fixed-reply-boundaries && sha256sum -c MANIFEST.sha256)
```

Default replay takes no arguments, compares saved results, and removes its
packet-local temporary Rust build. `--record` explicitly replaces only
results.json. GNU objdump 2.42, Python 3.12.3, rustc 1.95.0; input tool hashes,
full source snapshot IDs and original harness failures are in validation.json.
`offline.log` records the replay and four existing static regression tests:

```sh
python3 -B -m unittest tests.test_serialization_size_record_encoders_115 tests.test_serialization_vec_writer_twins_115 -v
```
`make doctor verify` passed before editing; doctor reports analysis ready but
exact rebuild not ready and Ghidra absent. `make reproduce` passed, retained
in reproduce.log. The full repository test runner was not run: validation is
limited to the explicitly inspected offline tests above. `make catalogue-check` failed with the pre-existing byte-evidence digest mismatch
for `RE-007-i3916-risk-tier-by-leverage/records.json` (catalogue.log); its current
file hash equals the baseline HEAD file hash, recorded in validation.json.
No shared inventory, generated progress or existing evidence
was edited. No networking or captured node/visor execution occurred.

## Limits and next question

This closes the selected size-counter boundary and sufficient-capacity payload
comparison gap. It does not close #11360. Decoder direction, complete handshake
framing, connection sequence, successful next request and runtime integration
remain outside this packet. Word and record names are structural placeholders;
no application meaning or authentication claim is made. Error-forwarding arms
that cannot be reached with these concrete successful-or-panicking scalar
helpers are not claimed as naturally exercised. No machine-code identity,
whole-function branch coverage, numerical credit or milestone change is sought.
Next bind the fixed reply decoder to these same synthetic payloads and check
its truncation/budget behavior before integrating a complete handshake.
