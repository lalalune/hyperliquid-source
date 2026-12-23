# RE-002 / #11387 / Foundation — which code needs the eight missing libc versions?

Linux x86-64 hl-node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `979e2fa219541d989738686f494d3d5c00d0d557`. Compared the relevant
source and packet paths again at `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`
with no changes. Integrated Cargo.lock SHA-256
`ec03b69f3a9fa861f2c3bc5167998262f25faf9cd33d68df111de1baa4484b48`.
Static parsing and offline compilation only. No captured code was run.

## Observations

[imports.txt](imports.txt) binds the eight provider/version pairs missing
from the [earlier peer identity link](../RE-002-node115-i11387-b/README.md)
to eleven imported functions. All 38 selected references agree with the
symbol, relocation kind, destination and addend of the earlier source
placements in their respective FDEs.

| libc.so.6 version | Symbol and #115 import slot (ELF VA) | References | Source family |
| --- | --- | ---: | --- |
| GLIBC_2.5 | splice 0x64ec9f0 | 1 | std Linux kernel copy |
| GLIBC_2.6 | __sched_cpucount 0x64ee9b0, sched_getcpu 0x64ee9b8 | 2 + 20 | jemalloc |
| GLIBC_2.7 | eventfd 0x64eb050 | 1 | Tokio I/O driver |
| GLIBC_2.9 | epoll_create1 0x64eb058, pipe2 0x64ec848 | 1 + 1 | Tokio I/O driver and std child stdio |
| GLIBC_2.15 | posix_spawnp 0x64ec7b8 | 1 | std Command::spawn |
| GLIBC_2.27 | copy_file_range 0x64eca00 | 5 | std regular file copy and probe |
| GLIBC_2.29 | posix_spawn_file_actions_addchdir_np 0x64ec750 | 1 | std Command::spawn |
| GLIBC_2.39 | pidfd_getpid 0x64ec818, pidfd_spawnp 0x64ec738 | 2 + 3 | std PidFd::pid and Command::spawn |

The two GLIBC_2.6 PLT entries at 0x63f1ac0 and 0x63f1ad0 jump through
JUMP_SLOT relocations. The other nine symbols use GLOB_DAT. The 38 sites
comprise 31 calls, five zero comparisons and two loads. For example, the
weak pidfd_spawnp slot is tested at 0x5c85c7f and 0x5c86809, then called
at 0x5c86838. The weak addchdir_np load and the splice load are counted
once each, without counting later register calls. The two pidfd symbols,
copy_file_range and addchdir_np have weak binding. The libm requirements
with the same GLIBC_2.29 spelling cannot fill the libc edge.

### New offline link experiment

[roots.txt](roots.txt) records four separate relocatable Linux links
against the same three archives. Only the requested linker root changes.
The Mio TCP listener bind control retains zero of the eleven symbols.
Tokio Driver::new retains epoll_create1 and eventfd through Mio Poll::new
and Waker::new. std Command::spawn retains five symbols with eight fields,
including pipe2. std sys::fs::copy retains two symbols with six fields.
Together they reproduce the multiplicities of 16/38 references by
symbol, binding, source relocation kind and addend. These three roots
account for seven distinct libc version labels, with GLIBC_2.9 shared.
The other 22 references agree with the [jemalloc source link](../RE-002-node115-jemalloc-source-link/README.md)
across 15 FDEs. The lock has no jemalloc package. This experiment uses
unversioned undefined symbols in ET_REL objects. The GNU version labels
come from #115. The individual roots isolate retention under section
garbage collection. They do not establish actual hl-node reachability.

### TLS and loader comparison

The target requires seven libraries and 53 provider/version pairs.
[imports.txt](imports.txt) reports ordered DT_NEEDED, the distinct import
tuples and missing/extra multiplicities. It recomputes the target from
its ELF, then reconstructs the two historical import multisets from the
hash-checked [recorded deltas](../RE-002-node115-i11387-b/offline.txt)
at `2014a59d0c9c9b36d5c2e21766adff8f8faa6645`. Those two Linux executables
were not rebuilt here. The ld-linux GLIBC_2.3 version node contributes
the difference between named-pair and verneed counts in all three.

| Link | DT_NEEDED | Version pairs | Missing occurrences | Extra occurrences |
| --- | ---: | ---: | ---: | ---: |
| #115 | 7 | 53 | 0 | 0 |
| Historical stock | 5 | 43 | 184 | 4 |
| Historical peer probe | 7 | 45 | 179 | 4 |

The historical probe places libssl and libcrypto last. #115 places them
second and third. All 58 #115 OpenSSL slots have decoded references,
314 to 30 libssl slots and 215 to 28 libcrypto slots. Only five of the
58 import tuples occur in the peer probe, one site each. The remaining
53 slots have 524 sites, including SSL_connect at 0x14ce2a8, SSL_read_ex
at 0x14cdd15 and SSL_write_ex at 0x14cb285. These are static uses across
the executable. Assigning every site to one HTTPS caller is unproven.
Neither adding TLS providers nor reordering them explains the eight
libc requirements above.

## Method and controls

* The seed catalogue has no address seeds. The audit joins .gnu.version,
  .gnu.version_r, .dynsym and the two RELA tables, preserving provider,
  version, name, binding, type, relocation kind and addend. The historical
  multiset comparison ignores placement. Local and symbol-free relocations
  are excluded. The selected target records retain addresses.
* Search .text for rel32 calls/jumps and candidate RIP-relative FF, 8B,
  8D and 83 /7 displacements. Recheck the PC-relative start and extent
  in the actual .eh_frame entry, decode each selected FDE completely and
  resolve the operand to the slot directly or via the PLT. Every ref row
  contains start, exclusive end, instruction VA, bytes and mnemonic.
  FDEs can serve multiple providers. In 184 distinct FDEs all 567 selected
  displacement bit changes redirect the operand away from its original
  slot and are rejected. This search excludes unrecognized instruction
  forms, register-level data flow and runtime dispatch.
* Source positions use the retained reports and linked-code.bin files
  identified by hash in imports.txt. For the 22 libc caller FDEs, 21
  previously placed bodies agree raw across 55,413 bytes. The prior
  9,849-byte spawn body agrees at 9,577 positions. Its other differences
  are confined to 84 declared four-byte relocation fields. No selected
  libc operand is masked. Earlier source images were rechecked, with
  no credit for new body coverage or fresh source generation.
* The new archive experiment uses the licensed Tokio 1.53.1 and Mio
  1.2.5 sources in src/net-utils/vendor, plus Rust 1.95.0 Linux std.
  The locked release profile uses opt-level 3, 16 codegen units,
  overflow checks, lto=false and panic=unwind. Source offsets differ
  from the placed target in some functions. No full-body comparison
  against these fresh archives is claimed.

## Reproduce

From the repo root with the authenticated ELF and work/index/node-115-fde.tsv.
Tested on Darwin 25.6.0 arm64 with Python 3.12.14, pyelftools 0.33,
Capstone 5.0.7, GNU nm 2.47.20260726, Cargo 1.95.0 (f2d3ce0bd),
rustc 1.95.0 (59807616e) with x86_64-unknown-linux-gnu std, and bundled
LLD 22.1.2. Ensure GNU nm and rustup are on PATH. The retained run used
one fresh Cargo build and repeated the audit and relocatable links with
identical outputs. Cargo warned about an unused zerocopy patch.
Archive hashes and symbol suffixes may differ with source paths.

```sh
set -eu
p=research/work-items/RE-002-i11387-pair23-B-libc-tls-xrefs
d=$(mktemp -d "$PWD/work/i11387-B.XXXXXX")
export CARGO_BUILD_JOBS=1 CARGO_TARGET_DIR="$d/target"
cargo +1.95.0 build --locked --offline --release --target x86_64-unknown-linux-gnu --manifest-path src/hl-node/Cargo.toml -p tokio -p mio
python3 -B "$p/audit.py" > "$d/imports.txt"
cmp "$p/imports.txt" "$d/imports.txt"
python3 -B "$p/roots.py" "$d/target" "$d/imports.txt" > "$d/roots.txt"
diff -u "$p/roots.txt" "$d/roots.txt"
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

## Remaining work

No gate change. This resolves the source attribution of the eight
historical libc version gaps. The current lock still lacks native-tls
and openssl. The next comparison needs a genuine outbound HTTPS path
and a new offline Linux executable from that exact lock, followed by
ordered library, version, relocation and linked-body checks on that ELF.
The original 131-crate version and feature closure remains separate.
