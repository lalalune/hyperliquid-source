# RE-011 #3922 · Forwarded HTTP request headers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.

The write forwarder calls `http::request::Builder::header::<&str, &str>`
twice. At 0x17497a5 it adds the literal `content-type: application/json`.
At 0x17498aa it adds each entry from a map. The forwarder inserted
`Content-Type` and the same value at 0x1748b23. The compiled builder
appends both values to the case-insensitive name. This is a property of
the request at construction. Subsequent wire encoding is outside the
comparison.

## Binary evidence

The complete 0x1750060..0x1750988 FDE matches an unplaced compiler function
from http 0.2.12. Of 2,344 bytes, 2,209 agree raw and all 2,208 outside
34 four-byte ELF relocation fields agree. Both builds produced the same
ET_REL section, linked binary, CFI program and 172 bytes of LSDA covering
27 call-site entries. The proof compares CFI instructions and the exception
table. FDE pointer values and the CIE are outside that comparison.

The [checker](verify.py) follows both direct calls and verifies the key
and value pointer loads and lengths. In the second call, 0x1749880 shifts
the entry index by 4. Offsets 0 and 8 select the key, 0xb0 and 0xb8 select
the value. The two 16-byte entries clarify the map type left open by the
[request cancellation work](../RE-011-i3922-request-cancel/README.md).
0x16f52a0 advances this iterator. The query loop uses 0x16f5650 for its
distinct owned values.

Each ELF field resolves through its own direct, dynamic or GOT reference.
[records.json](records.json) binds four panic coordinates to the matching
lines and columns of `http-0.2.12/src/header/map.rs`, verifies the unwind
PLT import and compares five function roles and lengths in each of the
static, promotable-even and promotable-odd Bytes tables. The odd and
even tables share their uniqueness function. These checks establish
referent identities and sizes within the probe. They do not establish
equivalence of all callees. The allocator, reserve, growth and insert
helpers have these observed size differences.

| Function | Node size | Probe size |
| --- | ---: | ---: |
| `_rjem_malloc` | 194 | 178 |
| `try_reserve_one` | 931 | 896 |
| `RawVec<ExtraValue<HeaderValue>>::grow_one` | 94 | 38 |
| `try_insert_entry` | 318 | 317 |

The compiler evidence includes the raw ET_REL section in [object.bin](object.bin)
and [compiler.json](compiler.json), plus the independently linked function,
its original object references and relocation addends. No node bytes or
operands enter the build. The probe uses a local URI `/`, the same method
and two header calls. The map traversal is outside the builder under test.
An upstream `OccupiedEntry::append` instantiates the shared growth routine.
Disabling MIR inlining in the root binary keeps the generic header function
as its own unit. Removing the POST and URI setup instead yields a 2,345-byte
function. The compiler settings are probe choices. Original build flags,
the complete 15,486-byte poll and whole-node equivalence remain open.

## Replay

Static replay uses Python 3.11+ and the adjacent
[response probe readers](../RE-011-i3922-rpc-forwarder-and-limiter/verify.py).
For a compiler replay use Linux x86-64, rustc 1.95.0, pyelftools and cached
[locked crates](harness/Cargo.lock). Use fresh output directories. The
last command runs only the synthetic Rust tests. No node, transport,
public RPC endpoint or chain is used.

```sh
p=research/work-items/RE-011-i3922-forward-request-header
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" --self-test
PYTHONPATH=tests python3 -B -m unittest -v test_evm_rpc_i3922_forward_request_header_115
export CARGO_BUILD_JOBS=1 RAYON_NUM_THREADS=1
bash "$p/build.sh" work/h24-1
bash "$p/build.sh" work/h24-2
python3 -B "$p/verify.py" --builds work/h24-1 work/h24-2 --self-test
bash "$p/check-behavior.sh" work/h24-1
```

The compiler check compares two fresh outputs before comparing their full
capture with the saved one. Build paths and linkers can change link hashes.
In a scratch checkout `--write` records a new, fully checked pair.

## Evidence

Change types: non-ui

Proof of change: Base `9a2a6afe921c4a56ff61f620fda1fd5f4cac156f` lacked a
registered body for 0x1750060. The new window is limited to that function.
The previous compiler restoration covered separate drop glue.

Runtime logs: [Two offline release builds and static comparison](offline.log)
and [synthetic request tests](behavior.log).

Test results: Both clean release builds matched. Seven corruptions were
rejected, including an altered validation instruction, redirected call,
truncation, wrong location, swapped Bytes tables, wrong relocation kind
and changed exception range. The [focused suite](../../../tests/test_evm_rpc_i3922_forward_request_header_115.py)
checks the capture, callers and table identities. The two offline Rust
tests cover duplicate and single headers, tab, non-ASCII, empty strings,
invalid names, rejected value bytes and persistent builder errors.

New code is MIT. Published crates retain their respective licenses.
