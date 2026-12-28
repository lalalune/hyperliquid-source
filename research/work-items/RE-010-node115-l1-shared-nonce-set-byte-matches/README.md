# RE-010 · Downstream copies of the nonce-ring decoder in node #115

- Component ID: `l1-shared` (issue #3914)
- Target: Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`
- Claim status: observation for the bytes, inference for names and crate layout
- Addresses are linked virtual addresses. The binary was read as data and never executed.

## Question and result

Node #115 holds three MessagePack copies of the `l1/src/nonce_set.rs:141:13`
decoder. The 337-byte copy at `0x4227d30` was already matched. Why are the
other two 353 bytes, and which Rust produces them?

| FDE | Bytes | Raw equal | Non-relocation | Provider |
| --- | ---: | ---: | ---: | --- |
| `0x2923c30..0x2923d91` | 353 | 325 | 325 / 325 | `0x17ca720` |
| `0x5b07c50..0x5b07db1` | 353 | 329 | 325 / 325 | `0x47c1ba0` |

Both are complete FDEs, relocation qualified, 706 bytes in total. Neither is raw
equal as a whole. One compiled body covers both. The mask is seven four-byte
fields per body taken from the compiler object (PC32, PLT32 and GOTPCREL).

## Observations

* The three providers are 3,627 bytes each and have the same instructions apart
  from PC-relative operands, so all three copies use one deserializer type.
  They differ in the crate that instantiated them.
* One build of the [harness](harness/nonces/src/lib.rs) gives both layouts from
  one source. The copy in the crate that defines `From<NonceSetDe>` is 337 bytes
  and equals `0x4227d30`. The copy in a crate that depends on it is 353 bytes
  and equals the two targets.
* The cause is inlining order. The defining crate inlines `from` before ThinLTO.
  A dependent crate sees only a call, so the result pointer `lea rcx,[rbx+8]` is
  formed first and `from` is imported and inlined later. Marking `from`
  `#[inline]` gives 360 bytes in the dependent crate instead of 353.
* The body also depends on other users of the ring iterator in the defining
  crate. With no other user, two registers swap (eight bytes). Deriving
  `Serialize` gives the target bytes, with or without `Clone`. A hand-written
  `Clone` or a method using `rposition` gave them too, so this does not prove
  which traits the original type has. Eleven other added methods did not match.

Each masked operand is resolved in the target and checked: the type name
`NonceSetDe`, the text `nonce invariant`, the source path, line and column, the
panic and deallocation slots, the provider and the unwind call.

The semantics were already established by
[RE-001-node115-nonce-ordering](../RE-001-node115-nonce-ordering/README.md) and
the first match by
[RE-010-node115-action-logic-byte-matches](../RE-010-node115-action-logic-byte-matches/README.md).
`0x4227d30` is a cross-check here and is not registered again.

## Reproduce

`rustc 1.95.0`, edition 2021, optimization level 3, overflow checks, ThinLTO and
default codegen units. Dependencies are locked in `harness/Cargo.lock`. Run from
the repository root, after `cargo fetch` for the harness.

```sh
python3 research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches/verify.py
python3 research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches/verify.py --rebuild
python3 -m unittest -v tests.test_l1_shared_nonce_set_byte_matches_115
(cd research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches && sha256sum -c MANIFEST.sha256)
```

Six controls must fail: a changed target digest, a changed opcode, a missing
relocation, the 337-byte body in a 353-byte window, a wrong FDE end and the
wrong provider. Output is in [validation.txt](validation.txt).

## RE-010 #3914 follow-up on the five readers

The original two-window comparison above leaves unwind records, data and
the compiled providers open. This follow-up adds the defining copy and two
JSON wrappers at `0x2923da0` and `0x4227e90`. All addresses and results
use the #115 digest at the top of this packet.

### Compiler comparisons

[providers.py](providers.py) checks the [control](provider-control.json.xz)
and [second build](provider-typed.json.xz) against the ELF. Both reproduce
1,553 fixed bytes in 1,685, with 1,557 raw equal. Each comparison accounts
for 33 four-byte PC32, GOTPCREL or PLT32 fields, the five CIE/CFA records and
15 LSDA sites using the existing reader comparator. The [13 data fields](provider-data.tsv)
include three distinct addresses for the same ten-byte name, five panic
literals and five location objects. The source path and line/column are
explicit build inputs. Their agreement verifies placement, with no independent
source-line inference. These references lacked compiler payloads in the
component audit. No new function windows are counted.

The [control](provider-control-calls.tsv) uses the original plain u64
harness and the action-logic JSON harness. All five direct provider calls
land on functions of different sizes from the compiled candidates. For
the [second comparison](provider-typed-calls.tsv) the MessagePack build
uses the [RE-008 newtype](../RE-008-node115-p02-nonce-set-provider/README.md),
the downstream Holder users from this packet, 64 codegen units for the
library and two for the binary. All three wrappers now reference matching
3,627-byte provider bodies, including their compared unwind records.
A 64-unit downstream probe had four extra trailing CFA padding bytes on
the 353-byte wrapper. No padding bytes are masked here. The packages,
versions and codegen partition are reproduction choices.

The JSON build enables raw_value and unbounded_depth. Its provider candidates
are 830, 994 and 1,041 bytes against the observed 829 and 868. The two
calls stay unresolved. Each wrapper's panic helper matches at `0x1680e80`.
Allocator and unwind import edges retain separate classifications. The
142 relocation fields in the four matching helper destinations remain
outside that fixed-byte comparison. Downstream ownership, full call/data
closure and component identity remain open.

### Static replay and independent source

[decode.py](decode.py) interprets the wrappers and providers with the
existing tracker harness and tools/x86_115.py. The runtime model supplies
allocator, libc, Once and panic hooks, an initialized baseline CPU feature
word at `0x6500098` and writable byte-search slots at `0x64fdc00/8`.
MessagePack starts with an empty marker cache and depth 1,024. JSON
starts at mode zero and depth 128. The harness compares the integer result
tag or JSON niche, a contiguous head-zero ring and successful cursor.
An ordering failure must reach the panic with the exact string, encoded
length and location. It makes no error-payload, failure-cursor, allocation
identity or unwinding claim.

| Format | Copies | Inputs per copy per fill | Success | Error | Order failure |
| --- | ---: | ---: | ---: | ---: | ---: |
| MessagePack | 3 | 612 | 181 | 426 | 5 |
| JSON | 2 | 37 | 16 | 18 | 3 |

Both memory fills (5a and a5) give [identical observations](decode.tsv)
within each format. The [3,820 traces](decode-paths.tsv) cover 102 distinct
FDE starts. Five individual unsigned branch changes from JB to JBE admit
a previously rejected duplicate. MessagePack probes include every isolated
marker and every single byte following a one-element header, plus signed
and unsigned integer boundaries, truncated payloads and the three binary
length widths. Empty binary values yield an empty ring. Nonempty samples
fail. Both formats finish parsing before checking strict order.

The independent [MessagePack prefix reader](../../../src/l1-shared/src/nonce_set/msgpack.rs)
returns an order error for the native panic. It bounds the count against
the remaining bytes before growing its buffer. The [integration test](../../../src/l1-shared/tests/nonce_decode_115.rs)
checks the existing node115-nonce-text reader against the same JSON results.
The all-ones Array32 length and complete f32 rejection are additional
source checks. Initial interpreter probes stopped at `0x3819a08` on f32
conversion and `0x5d0e58b` on a JSON decimal diagnostic. Complete floats
and JSON overflow diagnostics are excluded from the replay totals.

### Reproduction from the repository root

Use Bash, Python 3, rustc 1.95.0 and the locked offline dependencies. The
build script preserves linker objects in the scratch directory. The two
Python checks can also use the archived records alone. See the [offline log](provider-validation.log).

```sh
p=research/work-items/RE-010-node115-l1-shared-nonce-set-byte-matches
d=$(mktemp -d "$PWD/work/nonce.XXXXXX")
bash "$p/provider-build.sh" "$d"
python3 -B "$p/providers.py"
python3 -B "$p/decode.py"
python3 -B -m unittest discover -v -s tests -p test_l1_shared_nonce_set_byte_matches_115.py
cargo +1.95.0 test --locked --offline --manifest-path src/l1-shared/Cargo.toml --target-dir "$d/rust"
```
