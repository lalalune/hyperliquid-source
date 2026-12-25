# RE-002 #3929 · find-msvc-tools and the jemalloc small-bin refill path

Foundation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference revision `60f37a3dbb139b1a97a439870818732b3143ad35`.

**Finding.** Three independent PC-relative accesses bind the jemalloc
`tcache_bin_info` pointer slot to ELF VA `0x6728868` in .bss. The runtime
array address is unknown. The boot allocation and the spacing of two
slow-cache arrays independently support 36 small bins. This adds a data
binding to existing function matches without claiming new byte coverage.

## Build scope

The three MIT OR Apache-2.0 manifests under
`src/node115-{consensus,db,risk-spot-keyed-refresh}/vendor/find-msvc-tools-*/Cargo.toml`
give 0.1.16, 0.1.17 and 0.1.18 respectively. The first comes directly
from its manifest even though absent from the supplied version list.
Only the third tree is used for the consumer analysis. Its lockfile links
tikv-jemallocator through tikv-jemalloc-sys to cc 1.14.0 and find-msvc-tools
0.1.18. The sys manifest puts cc in build-dependencies. On the bundled
build path, build.rs:156,198 gets a compiler and supplies its path as CC.
In cc/src/lib.rs:4593,6218-6223 the compiler selector queries the helper,
which returns None for a non-msvc target environment before entering
find-msvc-tools/src/find_tools.rs:162. This assumes the GNU Linux target
for the local build. The native code below cannot establish the original
host, Cargo graph, discovery tool version or even its presence in #115.

## Evidence

All addresses are link-time VAs. Names follow the existing GCC 13 source
link and the bundled jemalloc C sources under the third tree's sys crate.
The earlier RE-002-node115-native-jemalloc-tcache-linkage transfer table
left the refill destination unattributed. The current native library
windows already name both endpoints. The following connects their data.

* At `0x63ee3f0` boot sets EDX to 36 and ECX to 64. The unsigned compare
  and CMOVAE select the larger of 36 and the dword at `0x6728850`
  (inferred nhbins). Doubling RDX supplies the byte count to base_alloc
  at `0x636b370`. The store at `0x63ee416` publishes RAX before the null
  check. This agrees with tcache.c:1059-1066 including the minimum 72
  bytes and 64-byte alignment argument.
* At `0x63e9c57` refill loads that slot, takes the slow pointer from
  [RDX], indexes the table by twice R8D and shifts a zero-extended
  16-bit capacity by the byte at slow+0x34+index. At `0x63e9c78`
  the SysV call to `0x6362190` passes cache_bin in RDX, the entry
  address in RCX, index in R8D and fill count in R9D. The subsequent
  store at `0x63e9c80` sets slow+0x58+index to one before the pop
  succeeds or fails (tcache.c:229-243). The two offsets differ by 36,
  consistent with lg_fill_div and bin_refilled in tcache_structs.h:35-38.
* At `0x63eb840` tcache_gc_small independently loads the same pointer
  into RDI. It reads the same two-byte entry and shift byte, tests
  capacity shifted by the proposed incremented divisor exponent and
  skips the byte update at `0x63eb85c` when zero (tcache.c:151-158).
  This describes the reached block for valid bins and shift counts.

## Reproduce

Run from the repository root with the materialized ELF and prior packets.
Tested offline on macOS arm64 with Python 3.12.14, Capstone 5.0.7 and
pyelftools 0.33. No target execution or compilation.

```sh
p=research/work-items/RE-002-node115-local23-find-msvc-tools-proof
python3 -B "$p/verify.py" >work/recheck
diff -u "$p/offline.log" work/recheck
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
```

[Raw proof](offline.log) includes input hashes, instruction spans and
FDE locations. The verifier reads the CIE encoding and five FDE ranges,
checks both hashes in dep-native-libraries-02.json and compares all
3,390 bytes against RE-002-node115-jemalloc-source-link/linked-code.bin
without masks. For the three tcache bodies it also hashes the earlier
vendor-census objects and computes all differences directly. Of 181
differing bytes, 176 fall in recorded relocation fields and five are
REX_GOTPCRELX MOV to LEA relaxations at the logged decimal body offsets.
The three slot displacements are PC32 with addend -4. Other relocation
destinations and full allocator behavior remain outside this check.

The in-memory control adds eight to the refill displacement and decodes
the changed instruction again. The resulting aligned slot `0x6728870`
fails agreement with both unchanged references independently of hashing.
No build equivalence or milestone change is claimed.
