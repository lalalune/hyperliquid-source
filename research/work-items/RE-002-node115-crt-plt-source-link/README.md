# RE-002 · Rebuilding the CRT and PLT of node #115

The [offline replay](rebuild.py) matches **7,160 bytes** across three disjoint regions of Linux x86-64 node #115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. This count includes previously qualified startup code and linker alignment. It adds no registry or milestone credit. Every byte in the three final regions is compared directly without masks.

| Region | Virtual interval | Equal bytes |
|---|---|---:|
| Entry point, four GCC helpers and alignment | [0x1419300, 0x14193f0) | 240 |
| Compiler popcount, two glibc wrappers, scalar CRT, PLT and alignment | [0x63f0960, 0x63f1ba0) | 4,672 |
| Initial .got.plt file contents | [0x64ee158, 0x64eea20) | 2,248 |

The [comparison](comparison.json) retains every input object digest, 18 relocation field records with destination and linked field hash, complete unlinked and linked body hashes, wrong-placement controls, and all 278 linker-generated import stub hashes. The [offline log](offline.txt) includes Ubuntu signature verification. In the order above, the concatenated local reconstruction hashes to `bfe94627a567aa5f0d3775b5da73fc3b12cabe3f4551741c55785472582acbe6`.

## Placement evidence

* The [startup verifier](../RE-002-node115-glibc-startup/packages.py) pins the Ubuntu Noble release and authenticates its InRelease signature, amd64 package index and libc6-dev package. The same signed index authenticates libgcc-13-dev. The glibc objects come from 2.39-0ubuntu8 and the GCC objects from 13.2.0-23ubuntu4. The earlier [GCC comparison](../RE-002-node115-gcc-crtstuff-provenance/README.md) also found the same crtbeginS.o executable bytes in GCC 13.3.
* A fresh Rust 1.95.0 build of an empty main supplies an independent placement anchor for the main pointer in Scrt1.o. Excluding the three compiler relocation fields only for that search leaves 27 fixed positions and one candidate among all 39-byte FDEs. Its address is 0x2cef8f0. The anchor itself is outside the raw equality count. The entry's MOV relaxes to LEA and its indirect call uses the named libc startup GOT slot. All 38 bytes then agree.
* The GCC helpers occupy one 185-byte object section. Their eleven fixups use section bounds, named GOT and PLT entries and the unique self-relative DSO handle. Both array relocations select the corresponding helper offsets. The [earlier scalar CRT observations](../RE-002-node115-crt-init-fini/README.md) now have candidate objects. Joining crti.o to crtn.o gives 27 bytes of .init and 13 bytes of .fini, including the __gmon_start__ GOT reference. The dynamic tags confirm both entry addresses.
* The Rust compiler-builtins archive contains a single 98-byte __popcountdi2 symbol at the unique matching text position 0x63f0960. Its object and the target lack a runtime FDE for that body. The two libc_nonshared.a members supply the following complete FDEs at 0x63f09d0 and 0x63f09f0. Before placement, atexit agrees at 13 of 18 positions and pthread_atfork at 11 of 16. Both use __dso_handle and a PLT call, respectively to __cxa_atexit and __register_atfork. All 34 bytes match after placement. The seven body controls each change the first relocation by one byte, or flip the first bit for code without relocations. Every control fails comparison.
* The .rela.plt order and symbol names generate a synthetic caller and a provider with return-only stubs. LLD places .dynamic, .plt and .got.plt at the corresponding ELF section addresses, producing all 4,464 PLT and 2,248 initial GOT.PLT bytes. Each generated JUMP_SLOT matches the target's name and slot address. Moving the PLT by 16 bytes leaves 298 mismatched PLT positions and 295 GOT.PLT mismatches. The provider does not implement any runtime semantics. The replay never runs it or the node.
* A separate LLD link of the startup objects, popcount and wrappers supplies the alignment bytes between bodies and sections. Source relocations and the independent PLT link supply every candidate instruction. No target instruction operand enters the candidate build.

These matches constrain executable layout and initial file data. They do not establish the original installed packages, the runtime contents of lazy binding slots, library implementations, or whole-image equivalence. The packet distributes only measurements and independent verification code. Ubuntu package objects retain their original package notices under usr/share/doc, and the compiler-builtins member retains the Rust distribution's upstream terms.

## Replay

Use Python 3.14.8 with pyelftools 0.33, GNU as and ar (binutils 2.47 here), zstd, gpgv and rustc 1.95.0 with its x86-64 Linux standard library and bundled LLD 22.1.2. Supply the trusted Ubuntu archive keyring containing the 2018 signer `F6ECB3762474EDA9D21B7022871920D1991BC93C`. The optional fetch mode downloads the pinned [signed release](https://archive.ubuntu.com/ubuntu/dists/noble/InRelease), compressed index, [libc6-dev](https://archive.ubuntu.com/ubuntu/pool/main/g/glibc/libc6-dev_2.39-0ubuntu8_amd64.deb) and [libgcc-13-dev](https://archive.ubuntu.com/ubuntu/pool/main/g/gcc-13/libgcc-13-dev_13.2.0-23ubuntu4_amd64.deb). No maintainer scripts run.

```sh
p=research/work-items/RE-002-node115-crt-plt-source-link
cache=$(mktemp -d)
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
export LC_ALL=C TZ=UTC
python3 -B "$p/rebuild.py" --cache "$cache" --keyring "$keyring" --fetch --output-code "$cache/first.bin"
python3 -B "$p/rebuild.py" --cache "$cache" --keyring "$keyring" --output-code "$cache/second.bin"
cmp "$cache/first.bin" "$cache/second.bin"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The two independent cached relinks gave the same JSON and local bytes. The output-code option is unnecessary for the comparisons.
