# RE-002 #11387 · Linux x86-64 #115 peer identity link

Can a DNS and IPv6 peer identity implementation add the missing TLS providers to the actual offline release link without disturbing its other imported relocations? How far does that leave the build from #115?

Tested main 2014a59d0c9c9b36d5c2e21766adff8f8faa6645, src/hl-node/Cargo.lock SHA-256 ec03b69f3a9fa861f2c3bc5167998262f25faf9cd33d68df111de1baa4484b48.
Target artifacts/node/115/hl-node SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
The supplied lalalune issue remains valid. The old three-library count predates RocksDB integration. The release manifest also already selects serde_json 1.0.152. The lock lacks native-tls and openssl. No hosting API used.

## Evidence

Change types: non-ui

Test results: From repository root with the indexed target present, run

```sh
(cd research/work-items/RE-002-node115-i11387-b && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-002-node115-i11387-b/replay.sh
```

Ubuntu 24.04.4 amd64, rustc 1.95.0 (59807616e), Cargo 1.95.0 (f2d3ce0bd), GCC 13.3.0, binutils 2.42, libssl-dev 3.0.13-0ubuntu3.18, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.32. replay.sh gives the exact two Cargo commands and object flags. On Boat the successful invocation used CXX=$PWD/work/i11387-b/cache-cxx timeout 255 bash research/work-items/RE-002-node115-i11387-b/replay.sh after repeated gateway timeouts. This temporary wrapper cached successful c++ -o object compilations by working directory and argument vector across retries at the same revision. A fresh uninterrupted build uses ordinary c++ directly. ELF hashes and linked addresses can vary with paths. No ELF under comparison was executed.

Proof of change: [Raw comparison](offline.txt) includes both build hashes, ordered NEEDED lists, call contexts, controls and the full residual relocation multiset. Unlike RE-002-node115-whole-dep-dynamic-proof's ordered import probe, this compares two links of the actual locked node. Stock has five libraries and 43 provider/version pairs. Retaining the independent Rust object by linker root adds only five GLOB_DAT references, all global functions with zero addend and OPENSSL_3.0.0. The set reaches seven libraries, with TLS providers last instead of second and third. No baseline imported relocation is lost. The added pairs bring the count to 45 of 53. Eight libc versions remain absent. The loader's GLIBC_2.3 entry is counted in verneed even though the named relocation filter misses it.

## Observations and inference

The empty seed catalogue supplies no boundaries. We decode both exact FDE intervals from work/index/node-115-fde.tsv and resolve indirect calls through RIP-relative GOT addresses. At 0x5bab832 in [0x5bab7f0,0x5bab900) SSL_ctrl receives 55 and zero. In [0x5bac020,0x5bac238) SSL_get0_param at 0x5bac0b3 supplies the parameter passed to set_hostflags at 0x5bac0c4 with 4. The host call at 0x5bac162 passes a variable length and the IP call at 0x5bac1be passes 16. Ubuntu openssl/ssl.h and openssl/x509v3.h identify command 55 as setting the TLS extension hostname and flag 4 as disabling partial wildcards. The implementation assumes already classified DNS or IPv6 input with these options enabled. It omits parsing, optional modes, empty names, error queue handling and connection ownership.

The linked Rust symbol is decoded separately. In-memory controls zero its flag immediate and redirect the flag call to the hostname slot. Both fail while the dynamic tables remain intact. No byte masks or registerable windows. The comparator counts undefined-symbol .rela.dyn and .rela.plt entries by provider, version, name, binding, type, relocation number and addend, ignoring placement. A dash indicates no resolved version provider. The experimental link still lacks 179 such occurrences and adds four relative to #115. This comparison omits local relocations, loader behavior and exact call graph equivalence.

The explicit link root isolates ABI feasibility. No production caller, native-tls integration, HTTPS behavior, full dependency lock or whole-node equivalence is claimed. No gate changes. make doctor returned with Ghidra unavailable. make verify passed artifact and import checks on the earlier checkout before timing out in verify_packets.py. Full validation remains centralized.
