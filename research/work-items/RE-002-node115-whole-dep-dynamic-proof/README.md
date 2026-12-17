# RE-002 #3929 · Can unversioned references reproduce the seven-library link?

Linux AMD64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `b7afab26968638c5f50e58fd5f8796fe725a398a`. Component dynamic / dynamic.

## Evidence

Two independent assemblies and links with GNU as and Rust 1.95.0's LLD 22.1.2
produce identical probes. All 508 undefined symbols agree in order, name,
binding, type and GNU version attribution. No explicit version directives are
needed with the seven installed Ubuntu 24.04 libraries. The [log](offline.txt)
pins those candidate files by hash and package version. It also records the
complete symbol relocation census by provider and four relocation classes.

| Exact metadata comparison | Target VA = file offset | Bytes |
|---|---|---:|
| .dynsym null and 508 undefined rows | 0x340 | 12216 |
| .gnu.version | 0x3310 | 1020 |
| .gnu.version_r | 0x370c | 960 |
| .gnu.hash | 0x3ad0 | 32 |
| .dynstr | 0x3af0 | 12533 |

These 26,761 bytes are unmasked link metadata. The probe takes the target's
ordered names, weak binding, TLS class, sole weak export name and NEEDED order
as inputs. The export's string position implies declaration before import 284.
Declaring it last instead changes 6,517 string bytes. Its placeholder has no
implementation claim. Six bytes differ in the excluded 24-byte defined row
(section, value and size). Swapping libc and libm changes 107 version requirement
bytes even though the version index array still matches. Corrupting the linked
SSL_CTX_free index from 6 to 7 falsely assigns it to libcrypto while preserving
OPENSSL_3.0.0. The provider comparison detects exactly this one error.

The verifier checks build-provenance's NEEDED order and immediate binding
and confirms all 131 vendor and eight fork directory markers from the inventory.
Those markers cannot assign Rust callers or pin local fork contents. The
prior CRT/PLT replay covered 278 stubs. Joining version indices to all 1,467
symbol relocations here leaves ten unversioned weak imports (16 relocations)
without a provider. All 924 absolute symbol relocations require libstdc++.
A version association describes a link requirement. Runtime resolution,
interposition, transitive dependencies and the historical package revisions
remain open. Both GLIBC_2.39 symbols are weak, with a zero-flags version
requirement. Within FDE 0xfe1a58 the null check at 0x5c87589 skips the
pidfd_getpid call at 0x5c87599 via JE to 0x5c875ab. Both RIP operands reach
0x64ec818. This local fallback cannot establish loader compatibility.

## The relocation exception

Only loader import 66, __tls_get_addr@GLIBC_2.3, lacks a symbol relocation.
The independent assembly references two TLS cells through TLSGD and PLT32
pairs. LLD retains the undefined versioned resolver while eliminating both
calls and all resolver relocations. The resulting FS load, LEA and RET agree
over these complete .eh_frame ranges. Each is a straight-line leaf. Addresses
are VAs, with .text file offsets lower by 0x1000.

| Start | FDE VA | [Linked hex](accessors.hex) decoded offset | Length |
|---|---|---:|---:|
| 0x150bfd0 | 0xcb1904 | 0 | 17 |
| 0x150bff0 | 0xcb1918 | 17 | 17 |
| 0x2dd6ac0 | 0xd95288 | 0 | 17 |

The first is already registered by RE-009. The latter two are candidates
for review, 34 target bytes. The first and third share code bytes. The model
takes .tbss size 0x660 and fits offsets +0x20 and +0x28 from the observed
thread-pointer displacements. Moving both cells eight bytes breaks each match.
This demonstrates a sufficient relaxation mechanism. Original relocatable
objects, source ownership and cell types are unknown. Next trace callers of
the second accessor to identify its cell. No Rust implementation, Cargo graph,
whole-ELF equality, gate or new registry credit is claimed.

## Reproduce

From repository root on the logged Ubuntu AMD64 toolchain with work/ present,
run the following static checks. Temporary objects are removed automatically.
Neither the target nor probes run. Assembly source and exact flags are in
[verify.py](verify.py). The retained hex comes from probe .text[455:489].

```sh
p=research/work-items/RE-002-node115-whole-dep-dynamic-proof
python3 "$p/verify.py" >work/dynamic-replay.txt
cmp "$p/offline.txt" work/dynamic-replay.txt
(cd "$p" && sha256sum -c MANIFEST.sha256)
```
