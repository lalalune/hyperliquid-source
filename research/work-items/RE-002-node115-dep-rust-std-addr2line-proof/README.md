# RE-002 #3929 · addr2line in #115 Linux x86-64 rust-std

Target `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base `ada01a7998f7d37a75afc1b06bcb7a4d156f4fbf`. Foundation dependency evidence only.

## Findings

RE-002-build-provenance records three addr2line paths starting at file offset
0x4380e8. RE-002-node115-vendor-inventory covers z_vendor and z_forks and
has no addr2line entry. The three /rust/deps paths instead lead through ten
R_X86_64_RELATIVE addends to ten 24-byte Location records in .data.rel.ro.
The pointer, length, line and column resolve to specific indexing, slicing
and unwrap expressions in the pinned archive. Eleven RIP-relative LEAs across
six FDEs select the same ordered locations in the same destination registers
as the fresh backtrace probe. Two functions share unit.rs line 453.

The std manifest in rust-src 1.95.0 declares optional addr2line 0.25.0 with
default features disabled and enables rustc-dep-of-std. Its library/Cargo.lock
selects 0.25.1 (MIT OR Apache-2.0), gimli and workspace core/alloc shims.
The node compiler stamp agrees with rustc 1.95.0 commit
59807616e1fa2540724bfbac14d7976d7e4a3860. The archive supplies source
coordinates. Code comes from ThinLTO of the distributed sysroot with probe.rs,
without rebuilding std from that archive. The results support stock std
integration. No local fork or private change is required to explain these
sites. Exact node flags, lockfile and changes elsewhere remain unknown.

## Native edges and limits

* 0x5c80c60 ResUnit::find_function_or_location closure calls LazyFunctions,
  LazyLines and LazyFunction initialization at 0x5c692a0, 0x5c6a1a0 and
  0x5c68a40. Its indirect call through 0x64df618 resolves to 0x141c267
  Lines::find_location. Unit lines 184 and 185 distinguish the address
  index from the resulting function index.
* Lines::find_location selects line.rs 156 or 166 for sequence or row
  bounds failure. Both routines use GOT slot 0x64df620 resolving to
  panic_bounds_check at 0x1680cbf. Peer bindings are explicit assumptions
  checked against catalogue body hashes. The two rsc peers retain their
  representative-type limitation.
* Raw probe differences are 21/809 and 12/313 bytes respectively. Re-encoding
  eight and three disp32 fields from named peers, slots and source coordinates
  leaves zero differences with no masks. The verifier reads actual pcrel
  start/range and CIE references at indexed .eh_frame records, decodes whole
  bodies and checks local direct jump boundaries. This is partial CFG checking.
  It does not establish indirect branch completeness or unwind equivalence.
* Existing node115-std-5c80c60 and node115-thinlto-141c267 already cover both
  bodies. Coordinator can use the data bindings for the former's linked
  comparison. No additive window credit. The other four FDEs differ in size
  (see offline.log), including 0x5c8a870 despite its prior ThinLTO match
  under a different build. Their remaining relocations and code differences
  are unresolved here. No inference of a fork from those differences.

## Evidence

- Change types: non-ui
- Test results: Boat Linux AMD64, Python 3.12.3, Capstone 5.0.7, pyelftools
  0.32, GNU nm 2.42. Base make doctor and make verify passed. Doctor reports
  exact_rebuild_ready false. Boat sync reported missing history during setup.
- Proof of change: offline.log contains all eleven edges and both comparison
  hashes. Swapping the two unit.rs line/column payloads in memory preserves
  the coordinate set but fails both ordered references and byte comparison.
  Neither executable is run.

From repository root with the indexed FDE TSV and rust-src installed, stage
the public input once if absent. The verifier checks the lock checksum before
reading archive contents.

```sh
mkdir -p work/addrproof
curl -fsSL https://static.crates.io/crates/addr2line/addr2line-0.25.1.crate -o work/addrproof/addr.crate
```

Offline replay

```sh
P=research/work-items/RE-002-node115-dep-rust-std-addr2line-proof
python3 "$P/verify.py" >work/addrproof/replay.log
cmp "$P/offline.log" work/addrproof/replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```
