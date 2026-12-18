# RE-001 #3929 · Pretty JSON callbacks over timed deques

Static analysis of Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6d14818757. Foundation allocation, dependency rust-core. No gate change.

## Observed extents and calls

What distinguishes the 1,182-byte bodies in empty-attribution residual
ledger rows 69102 and 69108? ELF VAs below are half-open .text FDEs.
File offsets equal VA minus 0x1000 here.

| Callback | Caller and both call sites | Stride | Value call | Raw equal | Outside relocations |
|---|---|---:|---|---:|---:|
| 0x3d52ea0..0x3d5333e | 0x4662170, 0x46622cc and 0x466230f | 40 | 0x3d53129 to 0x38b8990 | 1,106 | 1,094/1,094 |
| 0x3d53b20..0x3d53fbe | 0x4668a60, 0x4668bbc and 0x4668bff | 80 | 0x3d53da9 to 0x44d3100 | 1,107 | 1,094/1,094 |

The first outer key is `oh` from 0x7ba6da via the tail jump at
0x3d2db34. The second is `dvp` from 0x7d0a0a at 0x44d2898 in the
bridge writer. Each entry writer iterates over two slices. For example
0x46622c5 forms RSI+40 before the first call and 0x4662305 forms
RBX+40 before the second. The callbacks test the compound state,
emit newline or comma-newline, indent and open an inner pair. The
first element goes to 0x4592eb0 via calls at 0x3d5306d and 0x3d53ced.
At 0x3d53097 and 0x3d53d17 they add 16 to the saved item pointer.
The second serializer reads the key `pxs2` in the first case and
`b,t,e,i,h` in the second. census.json records the key loads,
addresses and the caller comparisons. Neither 962-byte caller is
registered here. Both ledger rows already have dependency attribution.

## Inference and limits

Demangled Rust v0 symbols identify core's FnMut::call_mut for a
mutable reference to the try_for_each adapter used by serde_core
collect_seq over VecDeque. The pretty JSON probe uses (Time,OraclePxs)
and (Time,EthEventId). Compare src/node115-risk-state-codecs/l/src/oracle.rs
and RE-008-alt-bridge-records/harness/l/src/bridge.rs. The time display,
event tag, hash and nested price rows are layout stand-ins. The original
Rust names and complete value encodings are unresolved. The first
default-layout bridge probe put h at +0. The explicit layout checks
h at +24 and e at +56, following 0x44d322b and 0x44d31c4.

Two disjoint target extents, zero raw-equal, two relocation-qualified,
zero unmatched. Both distinct compiler symbols emit the same unplaced
bytes. Only the value call at displacement field +650 changes role.
Swapping instances fails the value binding and swapping the callers
fails the stride comparison. There is one unique unlinked byte string.
The only masks are the 22 actual four-byte RELA operands per callback,
all with addend -4. Each target destination is checked. Each stable
byte and each displacement has a one-bit rejection control. Both
callbacks and both callers have equal CIE and CFA programs without LSDA.
A shortened range fails. bodies.bin holds unlinked bytes in table order.

Three panic locations resolve to serde_json/src/ser.rs at 510:42,
1979:9 and 1989:9. Source path prefixes differ. The unreachable text
matches all 40 bytes. GOT references resolve to memcpy and the panic,
addition and subtraction paths. The reserve, OraclePxs and serialize_key
helpers compare outside relocations. The time helper is 306 vs 323
bytes, EthEventId is 356 vs 498. No transitive, vtable, placement,
whole-ELF or helper credit. Next compare the time formatter against
the separate display implementation referenced at 0x4592f05.

## Reproduce

From the checkout root with Python 3.12.3, Capstone 5.0.7, GNU c++filt
2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2). No target execution.
The comparator stages Cargo.toml.in in a fresh directory under work,
using the locked offline serde 1.0.229 and serde_json 1.0.154 sources,
the existing jem_abi allocator probe, two jobs, ThinLTO, opt-level 3,
overflow checks, 16 codegen units, -Csave-temps and v0 symbols.
It requires two clean builds to agree on all records. The Rust test
checks tuple offsets, sizes and wrapped output. The exploratory
two-unit probe emitted 1,083-byte try_fold bodies instead.

```sh
p=research/work-items/RE-001-node115-pretty-time-deques
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py" work/pretty-time-deques --build
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Use a fresh output directory. Initial generation used census.py --write
and register.py --register followed by make catalogue.
