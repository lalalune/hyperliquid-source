# RE-002 #3929 · ripemd source discrimination at the #115 caller

Linux x86-64 node #115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested on Boat at base `120f0989056f10690d71bf72f5fde8537d040ba5`.
Scope is the foundation vendored-crates dependency and its revm caller.

**0.1.3 is the only joint match among five tested published releases.**
All five RustCrypto builds produce the same 5,771 bytes as the complete
compressor FDE, without relocations or masks. The four 0.1.x probes even
have identical unlinked caller text. Their compiler-emitted multiply
overflow records separate them.

| Published ripemd | Source relative to crate | Line | Column |
|---|---|---:|---:|
| 0.1.0 and 0.1.1 | src/lib.rs | 157 | 1 |
| 0.1.2 | src/lib.rs | 158 | 1 |
| 0.1.3 | src/lib.rs | 160 | 1 |
| 0.2.0 | src/block_api.rs | 146 | 1 |
| #115 | src/lib.rs | 160 | 1 |

## Evidence

The [inventory](../RE-002-node115-vendor-inventory/inventory.json) records
only src/lib.rs and [build provenance](../RE-002-build-provenance/provenance-115.json)
has no version in the directory name. The seed catalogue has no ripemd name.
The byte catalogue already counts both bodies. The verifier rechecks both
catalogue hashes and compares the 631-byte wrapper directly to offset 10079
of [the linked revm replay](../RE-002-node115-revm-crypto-link/linked-code.bin).
That replay uses revm-precompile 36.0.3 and its sv2 lock pins the same
0.1.3 archive as archives.sha256. Its result alone leaves alternatives open.

The [offline trace](offline.txt) shows the static chain. Relative relocation
0x64bff88 points at 0x5bed950. The wrapper loads the compressor from
0x64ec328 into r15 for the input loop and r13 for two padding calls.
The other padding path calls through that slot directly. It resolves to
0x5c3ce60. The verifier reads both FDEs using the common CIE encoding,
walks wrapper branch successors with the final panic call treated as
terminal, and resolves the two shift checks (58 and 55) to the same
cold block at 0x5bedbba. That block passes 0x64c00e8 in rdi to the
helper through 0x64df870. The location's relative relocation resolves to
0x4460d5 and the following length, line and column are 55, 160 and 1.

The independent Rust probe instantiates Ripemd160::digest. Each build's
probe relocations identify the actual compressor symbol, the location
preceding panic_const_mul_overflow and its filename pointer. Only the
directory prefix is discarded for location comparison. In 0.1.3 the
bit-length calculation at src/lib.rs line 112 expands from the macro
invocation on line 160. The shifts are consistent with multiplying a
block count by 64 and converting the byte count to bits. Static branch
presence says nothing about runtime reachability for valid slices.

## Replay

Run from the repository root with Python 3.12, tool versions in offline.txt,
GNU ar and Cargo +1.95.0. For a cold cache only, append `--fetch` to
the Python command once to obtain the pinned crates.io inputs. The initial
offline 0.2.0 build lacked const-oid 0.10.3. A locked fetch supplied it.
The archives are MIT OR Apache-2.0, kept in work/rip outside this packet.
Their pins come from the crates.io sparse index ri/pe/ripemd. v1.lock
uses digest 0.10.7 with the path package version varied per archive.
v2.lock uses digest 0.11.3. Each temporary project uses probe.toml,
release optimization, overflow checks, one codegen unit and two jobs.

```sh
set -e
P=research/work-items/RE-002-node115-dep-vendored-crates-ripemd-proof
make doctor
make verify
python3 "$P/verify.py" >work/ripemd-replay.txt
cmp "$P/offline.txt" work/ripemd-replay.txt
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The verifier flips one bit at offset 200 in a copy of the real compressor
and requires zero matches. Changing the decoded source line to 158 instead
selects 0.1.2. These controls operate after target authentication.

## Limits

The result supports a 0.1.3-compatible source layout under this build.
A local patch preserving the observed code and coordinates remains possible.
The original Cargo graph, feature flags, exact compiler settings and
z_forks/revm-precompile revision remain unknown. Probe caller sizes
562 and 548 differ from the node's 631-byte wrapper. Probe imports and
caller relocations remain unlinked. This comparison does not recover
helper bodies, registry dispatch, gas behavior or private changes elsewhere.
No captured execution, new registerable window, gate or coverage increase.
