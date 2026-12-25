# RE-002 #3929 · glibc cleanup in the #115 cgroup v1 reader

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Tested base `00efe93c37332eb1bddaae5e4ee298a6e3a2415a`. Foundation, native-libraries / glibc
interface. The code belongs to Rust. Only this report, MIT verifier, offline
measurements and relative manifest change. No catalogue or gate changes.

## Candidates for the coordinator

| Existing window | Owner | Registered equal bytes | Remaining fields | Verified including fields |
|---|---|---:|---:|---:|
| node115-thinlto-5c81db0 | rust-std | 1090/1124 | 9 | 1124/1124 |
| node115-std-surface-5c73130 | rust-core | 18/23 | 2 | 23/23 |

These are upgrades to existing comparisons. The verifier compares original
object sections and computed signed operands separately. It emits no linked
image. The [external slots](../RE-002-node115-thinlto-external-slots-link/)
and [constant references](../RE-002-node115-thinlto-constant-references/)
passes had already placed eight and three reader fields respectively, including
the close slots. Replay hashes the latter partial body and recomputes all
34 differing positions. The remaining calls cover two reserves, open_c,
the allocating C-string helper, two error drops, read_to_string, trim and
the Result drop. That drop has five differences at offsets 10,11,19,20,21.
The log gives both unlinked sections in hex, hashes, offsets and all 22
x86-64 relocation kinds, addends, destinations and predicted little-endian
fields. The comparison excludes no bytes in the two subjects.

## What the ELF establishes

* Two calls in available_parallelism at 0x5c9e0f9 and 0x5c9e11b pass
  cpu.cfs_quota_us and cpu.cfs_period_us with lengths 16 and 17. Both reach
  0x5c81db0. The compiler symbol and Rust 1.95.0 library/std/src/sys/thread/unix.rs
  lines 918–932 identify the quota_v1 parse_file closure. It opens the
  path, restores the buffer with pop, then consumes the open result.
* Reader FDE 0x13cc7f0 points to 0x3fef4c. All 52 bytes of the compiler
  exception section agree. Decoding the call-site table places PathBuf::pop
  under 0x5c821fa. This pad passes rbp-0x58 to 0x5c73130. Tag zero loads
  the descriptor at +4 and jumps through close. The other branch passes
  +8 to the io::Error destructor. Four indexed 23-byte FDEs share the
  non-field bytes and close binding. Only this one targets the independently
  registered std error peer 0x5c74b90. This test excludes the reader call
  when selecting the drop address.
* After successful open, the read and its error destructor share pad
  0x5c821e6. It loads the descriptor at rbp-0x48 and calls close directly
  through the GOT. Normal read failure and success close at 0x5c82088 and
  0x5c82098. The Result cleanup call itself has action 1 and lands at
  0x5c8220e, which calls panic_in_cleanup. The two resume calls go through
  PLT 0x63f0a50 and libgcc_s.so.1 _Unwind_Resume@GCC_3.0.
* The four close operands select GLOB_DAT 0x64dfe78 for libc.so.6
  close@GLIBC_2.2.5. The same dynsym has a separate JUMP_SLOT at 0x64ee1a8.
  memcpy needs GLIBC_2.14. DT_NEEDED and the maximum GLIBC_2.39 requirement
  agree with [build provenance](../RE-002-build-provenance/).
  The [vendor inventory](../RE-002-node115-vendor-inventory/) has no glibc
  vendor or fork directory. Neither that absence nor the version table
  determines the actual runtime provider, patches or interposition.

## Method and limits

The pinned [std surface harness](../RE-002-node115-std-surface-link/harness/)
drives rustc 1.95.0 ThinLTO with 16 codegen units, optimization level 3,
overflow checks and the existing allocator ABI shim. Only compilation occurs.
The published std object gave a 916-byte reader. A minimal available_parallelism
build gave 1319 bytes with the default allocator and 1108 with the shim.
These exploratory lengths failed the extent test. The successful configuration
is a source hypothesis. Original flags and the node's full build remain open.

For each PC-relative field the verifier computes destination plus ELF addend
minus field VA. It checks actual FDE starts and ranges, instruction boundaries,
branch targets, registered helper symbols and hashes. Eight peer sections
agree outside their own relocation fields. Their internal fields are outside
this claim. The external core panic helper uses its existing exact catalogue
binding. Local GOT destinations use RELATIVE entries. The NUL error descriptor
uses a separate source pointer relocation, message and full descriptor bytes.
No node operands populate the candidate. No runtime path or whole-ELF
equivalence is claimed. The next step is independent registration review
of the two existing rows.

## Offline replay from the repository root

Use rustc +1.95.0 with rust-src, Python 3.12, pyelftools 0.32, Capstone 5.0.7
and the existing work/index/node-115-fde.tsv. Baseline make doctor and
make verify passed. The verifier rejects a flipped displacement and the
other close slot for each body, plus a corrupted LSDA landing offset.

```sh
P=research/work-items/RE-002-node115-dep-native-libraries-glibc-proof
python3 "$P/verify.py" > work/glibc-replay.log && cmp "$P/offline.log" work/glibc-replay.log
(cd "$P" && sha256sum -c MANIFEST.sha256)
```

The Rust compiler output excerpts retain Rust's MIT terms below.

MIT License

Copyright (c) The Rust Project Developers

Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
