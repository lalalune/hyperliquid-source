# RE-002 #3929 · How does ContainsRange unwind after loader TLS relaxation?

Foundation / native-libraries, Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `f9da05f51bbdb6ffc24375b003743eac78660f8a`.
Static evidence only. All addresses are ELF virtual addresses.

## New data candidates

| Section | Half-open range | Result |
| --- | --- | --- |
| .eh_frame | 0x13edc94–0x13edcec | 56 hot + 32 cold bytes equal |
| .gcc_except_table | 0x4153da–0x4153ec | 10 hot + 8 cold bytes equal |

The base catalogue data windows have no intersection with these ranges.
The [LSDA audit](../RE-002-i3929-release-lsda-tdata-audit/README.md) already
describes target tables. Here a fresh compilation and a separate derivation
from control flow agree on all 106 bytes without masks. The FDE and LSDA
line of [offline.log](offline.log) contains the four candidate hex strings
in table order and the preceding lines give each combined digest.
No new text coverage, ownership edits or gate requested.

## Observations

The [build record](../RE-002-build-provenance/provenance-115.json) names
/lib64/ld-linux-x86-64.so.2 and the matching DT_NEEDED soname. The
[vendor inventory](../RE-002-node115-vendor-inventory/README.md) describes
crate and fork paths and supplies no loader build pin. Joining dynamic
symbols with version requirements confirms the [dynamic census](../RE-002-node115-whole-dep-dynamic-proof/README.md).
Only undefined symbol 66 uses this provider, __tls_get_addr at GLIBC_2.3.
Neither RELA table references it. The probe repeats this result with symbol 2.
Six TLSGD / PLT32 resolver pairs across the caller and cleanup become FS base
loads plus additions through TPOFF64 slots 0x64ed818 and 0x64ed820.
These address libstdc++ __once_callable and __once_call at GLIBCXX_3.4.11.
The adjacent GLOB_DAT slot supplies __once_proxy.

The verifier compares three registered [source link](../RE-002-node115-rocksdb-snappy-text-tail/README.md)
slices directly with the ELF. All 679 bytes agree. The caller at 0x5f31250
takes the address of the 306-byte callback at 0x5f2eb90. Its protected
interval [0x5f312c1,0x5f3136d) includes pthread_once and the nonzero
return path to __throw_system_error. Action zero with landing pad
0x5f31372 routes cleanup through RBX to 0x5f31204. That fragment clears
both TLS cells before the stack guard selects _Unwind_Resume or
__stack_chk_fail. The cold LSDA covers only the five-byte resume call
and supplies no further landing pad. This is static exception routing.
No exception or node was run.

## Source and placement inference

[probe.cc](probe.cc) is an independent ABI experiment using the installed
GNU C++ headers. For layout and lookup semantics I inspected
rocksdb/db/range_tombstone_fragmenter.{h,cc} in the [pinned public crate](https://static.crates.io/crates/librocksdb-sys/librocksdb-sys-0.11.0+8.1.1.crate)
librocksdb-sys 0.11.0+8.1.1, verified SHA-256
`d3386f101bcb4bd252d8e9d2fb41ec3b0862a15a62b478c355b2982efa469e3e`.
Three vector objects precede the once flag and ordered set. The probe
uses uniform vector element types and an external population stub.
Its 42-byte callback does not reproduce the 306-byte insertion helper.
The public source is unnecessary for offline replay. GCC and LLD versions,
mutex header hash, ET_REL excerpts, relocation tuples (offset, ELF type,
destination, addend), PIE bytes and all differing caller/cleanup offsets
are in the log. The fresh PIE differs at 26/302 and 12/71 positions
respectively, confined to displacement fields, including the changed callback.
No instructions are patched.

Each raw GCC FDE differs in 11 positions across the CIE back-reference
and the two PC-relative fields. The preceding peer at 0x5f28f36 gives
the next FDE and table starts by its record lengths. The following peer
at 0x5f32e90 bounds both ends. Their shared zPLR CIE resolves through
0x64fee68 to __gxx_personality_v0. The verifier serializes the GCC records
using these anchors, registered text starts and table offsets. It also
builds CFI from stack changes, saved registers and the split epilogue,
and ULEB call-site records from decoded calls and branches. Both must
match before acceptance. Actual unwind index entries cross-check the
placements. Flipping the landing offset at 0x4153e1 or the cold CFA
offset at 0x13edce2 must invalidate the corresponding record.

## Offline replay from repository root

Use Ubuntu x86-64 GCC 13.3 with distribution defaults, Python 3.12,
Capstone 5.0.7, pyelftools 0.32 and rust-lld from Rust 1.95.0.
[verify.py](verify.py) records the compile and link arguments in
compile_probe and uses temporary files under work/. No probe is executed.

```sh
p=research/work-items/RE-002-node115-dep-dynamic-ld-linux-x86-64-so-2-proof
make doctor
make verify
mkdir -p work/ldproof
python3 "$p/verify.py" >work/ldproof/replay
cmp "$p/offline.log" work/ldproof/replay
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Doctor passed. Base verification stopped at an unrelated packet digest
mismatch for src/node115-agent-erase-state/nonce.rs. Run the focused
commands independently. MANIFEST.sha256 covers the four other files.
No Rust implementation or whole-library equivalence is claimed.
The original link flags, runtime loader binary, local patches and private
fork identity remain unknown. Can the same peer placement recover the
exception records of the neighboring RocksDB once callers?
