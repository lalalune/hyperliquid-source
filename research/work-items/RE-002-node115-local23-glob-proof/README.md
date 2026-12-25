# RE-002 #3929 · vendored-crates · glob directory consumer

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source and references at Git `05ed4f97e01f3b21b959296eddf72500277a5f24`.
All addresses are ELF virtual addresses before load bias.

Does the direct readdir PLT caller establish glob ownership? **No.** Its
directory-only skip flag, result stride and three error paths identify a
RocksDB GetChildren-compatible operation. This resolves one competing
attribution and places the option byte at RCX + 0x51 for this entry.

## Source comparison

Paths below are under `src/node115-db/vendor/`. The licensed
`glob-0.3.4/Cargo.toml` (MIT OR Apache-2.0) identifies the local source.
`librocksdb-sys-0.11.0+8.1.1/Cargo.toml` declares glob 0.3 as a build
dependency. A declaration alone establishes neither actual invocation nor
selection by the independent DB build. A concrete source consumer is
`clang-sys-1.9.1/build/common.rs` search_directory, which escapes the directory,
requires literal separators and calls glob_with. Its sibling dynamic.rs
provides Linux library patterns. In `glob-0.3.4/src/lib.rs` glob_with validates
the pattern (210), Pattern::new can return three diagnostics (603–718),
and wildcard expansion collects read_dir entries with cached filenames,
sorts descending and handles special dot names separately (942–975).
The five contiguous probes in offline.log have zero ELF hits. Missing
strings are weak evidence because optimization can split or remove them.

## Target observations and inference

* The FDE at 0x13f9e58 gives [0x60055f0,0x6005a93) using the observed
  signed PC-relative 32-bit initial location and 32-bit range. A separate
  R_X86_64_RELATIVE at 0x64d03d0 points to the entry. No class or vtable
  slot number is assumed.
* Scanning every .text E8 displacement to 0x63f15b0 yields one candidate,
  0x600569b. The PLT jump resolves via 0x64ee728 to readdir. The surrounding
  opendir, errno accessor, strlen and closedir calls resolve independently.
* RDX supplies the directory string object, RCX is saved at [rsp+0x28],
  R8 supplies the output object. At 0x60056ac only d_type 4 takes the
  directory checks. Name bytes at +0x13 are compared to exact NUL-terminated
  dot and dot-dot. Both go back to errno reset at 0x6005690. Other directories
  also loop if the saved RCX byte at +0x51 is nonzero. Non-directories
  bypass that flag. The fast append advances [rbx+8] by 32 at 0x6005763.
* At 0x6005800 errno is saved before closedir. The saved error takes
  precedence over close failure at 0x600580c. Replaying overlapping
  immediate stores recovers `While readdir` and `While closedir` even though
  neither requires a contiguous literal. The open error uses a RIP-relative
  reference to `While opendir` at 0x4331bf.
* These observations match the non-ASSERT_STATUS_CHECKED filter and error
  order in `librocksdb-sys-0.11.0+8.1.1/rocksdb/env/fs_posix.cc` lines
  562–617. The inferred field is IOOptions::do_not_recurse under the
  Linux dirent and SysV C++ calling conventions. This is a local semantic
  match, without an exact RocksDB release or global build flag claim.

## Evidence

From the repository root with work/ present, Python 3.12.14 and pyelftools
0.33 were used for replay. The log pins all comparison inputs. No masks,
catalogue differences, target execution or compilation are involved.

```sh
python3 -B research/work-items/RE-002-node115-local23-glob-proof/verify.py >work/recheck
diff -u research/work-items/RE-002-node115-local23-glob-proof/offline.log work/recheck
(cd research/work-items/RE-002-node115-local23-glob-proof && shasum -a 256 -c MANIFEST.sha256)
```

The in-memory +0x51 to +0x50 displacement mutation after digest validation
fails the filter check at 0x60056e0. The original passes. The direct call
census excludes indirect dispatch and the distinct readdir64 import.
A positive caller binding to glob's pattern parser or expansion remains
open, including through those other paths. No target choice among 0.3.2,
0.3.3 and 0.3.4 follows. No build, equivalence or gate change is claimed.
