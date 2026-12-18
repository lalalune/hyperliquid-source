# RE-002 #3929 · HTTP header tables in the #115 ELF

RR04, ELF integration, foundation dependencies. Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `e7372170ebc2f94a3396177c787338f897f8b466` plus the lane's
[locked fork build](../RE-002-i3929-elf-h2-store/README.md).
Static analysis and licensed dependency compilation only. No gate or
registration change.

## Which data do the lookups actually use?

The complete file has seven occurrences of the compiled 648-byte length
array. The checker scans .text for REX.W LEA RIP-relative references to
those starts, then checks all nine against object PC32 fields in matched
FDEs. Addresses are ELF VAs. File offsets subtract 0x1000 for .text,
0x2000 for GOT and RELRO, 0x3000 for .data and zero for .rodata.

| Lengths | Names | User | Direct E8 calls to leaf |
| --- | --- | --- | ---: |
| 0x482c10 | 0x482e98 | 0x177e6a0 | 2 |
| 0x49b438 | none needed | 0x17a83d0 h2 calculate_headermap_size | inline |
| 0x619c28 | 0x619eb0 | 0x2e542f0 | 6 |
| 0x61bf50 | 0x61c1d8 | 0x2e5a4d0 | 3 |
| 0x61d710 | 0x61d998 | 0x2e69e40 | 1 |
| 0x620800 | 0x6459df8 | 0x2e768f0 and twice in 0x2e77070 | 2 |
| 0x623998 | 0x623c20 | 0x2e97c40 | 1 |

Five leaves index signed 32-bit displacements relative to the name table
base. Subtract the object relocation's byte offset from its addend to
cancel the per-entry P in S+A-P. The sixth uses 81 zero qwords with
RELATIVE addends. Its two inline peers share the same two compiled sections.
All six yield the same ordered 81 strings from accept to x-xss-protection,
1,135 bytes per list. DIL supplies the index, RAX the pointer and RDX the
length. An in-range enum is a precondition. The separate length-only user
indexes via R10 at 0x17a846d, accumulates the value length and adds 32
with checked arithmetic. Total distinct table bytes are 6,804, plus
6,010 distinct string bytes after union by address. This is a measured
footprint with overlap against earlier work. In particular
[RE-001](../RE-001-i11387-w12n43-http-standard-header/README.md) identified
0x2e542f0 and [RE-012](../RE-012-node115-header-name-lookup/README.md)
identified the absolute table. The new result joins the full family to
object relocations and separates two otherwise ambiguous callers.

## Fork discrimination and comparison

Call 0x173bf8d through GOT 0x64e16d0 selects 0x2e97c60.
Both 2,991-byte strip_connection_headers copies have the same masked
code. Each calls a different leaf at field +531. Seven Location pairs
disagree in path and line while retaining the column. All four metadata
cycles per caller agree with that distinction, including the return
edge to the mutable callsite, the event label and the module strings.

| Caller | Compiled candidate | File | Event lines | Lookup |
| --- | --- | --- | --- | --- |
| 0x2e97c60 | patched Hyper 0.14.16 | z_forks/hyper-fork/src/proto/h2/mod.rs | 48,58,62,66 | 0x2e97c40 |
| 0x2e6a390 | Hyper 0.14.29 | z_vendor/hyper/src/proto/h2/mod.rs | 49,59,63,67 | 0x2e69e40 |

The 32-byte key loads encode ordinals 68,69,71,67,20 for trailer,
transfer-encoding, upgrade, te and connection. The two custom names
keep-alive and proxy-connection use HeaderName::from_lowercase through
0x64e24d0. These data support the dependency assignment. The matching
objects do not uniquely identify all crate versions or codegen units.

[Raw output](offline.log) includes all 92 operand fields per caller,
both unlinked and captured body hashes, FDE records, section numbers,
literal destinations, GOT targets, vtable slots and direct-call probes.
Body rows report length, equal raw bytes and equal unmasked bytes.
The final list on each row gives decimal offset/type/addend. Only four
bytes per compiler relocation of type 2, 4 or 9 are masked. No placement.
Of 33 distinct FDEs with 20 unlinked body hashes, zero are raw matches.
14,931 of 16,236 bytes agree raw and all 14,868 outside fields agree.
This includes 16 matched immediate destinations on each side with seven
shared and both lookup leaves already counted. The checker compares
CIE, CFA program, extent, personality, LSDA and types via unwind_compare_115.
The fork caller alone has four extra trailing zero bytes in the object
CFA program. Both programs are retained. Shifted lengths, changed first
literal or code byte and rotated names fail equality. Direct calls are
checked on instruction boundaries by linear decoding within enclosing
FDEs. No indirect-call completeness claim.

Excluded are the 409 versus 413 byte __is_enabled mismatch, TLSGD relaxation
in get_default, the external _Unwind_Resume stub and transitive closure
of the other callees. MAX_LEVEL is checked as a GOT destination only.
No source lock for the entire binary or whole-ELF equivalence follows.
Next resolve the two header-size bounds panic operands via the pinned
http source path and distinguish the __is_enabled TLS access.

## Replay

Linux x86-64, Python 3.12.3, Capstone 5.0.7, rustc 1.95.0
(59807616e), Cargo 1.95.0. Run from repository root. First follow the
[store replay](../RE-002-i3929-elf-h2-store/README.md) to produce
work/thin12A and work/thin12B. The two additional builds use the
[h2 census harness](../RE-002-i3929-h2-tracing-log-census/harness/Cargo.toml)
with lock SHA-256
`0ecb88bf5af23ace1f1f621b542d7afecbf35e23b7509f10325d5d5cf51e8928`,
release ThinLTO, overflow checks and remapped vendor path. Both pairs
gave identical output. No built client or captured executable was run.

```sh
set -eu
p=research/work-items/RE-002-i3929-elf-header-tables
for d in A B; do
  bash "$p/build.sh" "vend13$d"
  python3 -B "$p/check.py" "work/thin12$d" "work/vend13$d" >"work/header13$d.log"
  cmp "$p/offline.log" "work/header13$d.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
