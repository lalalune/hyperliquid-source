# RE-009 #3910 · Owned key pinned read at 0x3d5e960

Storage allocation, published rocksdb 0.21.0 dependency (Apache-2.0).
Linux x86-64 node #115 `artifacts/node/115/hl-node`, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 34abd96e43 plus the storage commits through 3556dc4055. Static only.
This compares the backend of the [EVM readers](../RE-015-node115-evm-db-table-reads/README.md).
It uses the earlier [pinned read analysis](../RE-011-i3922-evm-rpc-rebuild-pinned-read/README.md)
for the call and cleanup identities.

## Reproduce

Linux x86-64, Python 3.12 with pyelftools 0.33, rustc 1.95.0
59807616e with LLVM 22.1.2, libclang, locked Cargo cache. From the root
with two fresh directories one level under work/ run

```sh
p=research/work-items/RE-009-i3910-pinned-account-read
for i in a b; do
    bash "$p/build.sh" work/pin14$i >work/pin14$i.log 2>&1
    python3 -B "$p/census.py" work/pin14$i >work/pin${i}14.log
    cmp work/pin${i}14.log "$p/offline.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [slot delete](../RE-009-node115-db-table-delete/README.md) manifest,
lockfile and bindings-only patch provide the build environment. Each build
uses release ThinLTO with overflow checks and tikv-jemallocator 0.6.0.
Only the final crate switches between 2 and 256 codegen units. Generated
bindings warn about naming. The linker allows unresolved symbols. Neither
probe nor capture is executed. Use census.py with `--write` to regenerate
[census.json](census.json) and bodies.bin. Use `--register` for the census
delta in fp-storage and run make catalogue.

## Evidence

Two callers retain get_pinned on a Vec key, one consuming the optional
result and one returning it. The 2-CGU build gives 569 bytes in the complete
function and FDE at ELF VA [0x3d5e960, 0x3d5eb99). E8s at 0x38c2bfd,
0x3d4876c, 0x3d4889c and 0x3d489e0 all lead here. Key capacity, pointer
and length load from RDX+0/8/16. The native options constructor at
0x3d5e98b and pinned read at 0x3d5e9d0 go through distinct dynamic slots.
The 256-CGU result differs in extent and matches the already registered
576-byte archive read [0x2a0d810, 0x2a0da50). The two differences in
cleanup destinations and diagnostic references are checked separately.

[Both builds](offline.log) reproduced 505/569 and 513/576 raw. Outside
the 16 four-byte object fields in each, 505/505 and 512/512 agree.
The comparator checks STT_FUNC, FDE range and CFI, CIE and personality,
and both 16-byte exception tables. It places 13 GOT references per read
by unique dynamic symbols or RELATIVE entries, checking registered native
bodies and [batch](../RE-009-i3910-account-batch/README.md) helper targets.
It also places the PLT unwind call and the respective ReadOptions cleanup
call. Each cleanup object resolves all three GOT calls and matches 93/93
at its registered address (0x3d59410 or 0x29edc80). Identical cleanup
object bytes alone cannot distinguish them.

The two compiler diagnostics match byte for byte. Both 152-byte occurrences
in the ELF were tested via S+A-P on each PC32. Only 0x7bd742 works at
0x3d5e960+0xf5, and only 0x602622 at 0x2a0d810+0xf7. This selects by
observed displacement. The registry therefore keeps just the first
read's PC32 masked and stores its other 565 bytes placed. The replay
rejects swapped copies, shifts, truncation and single bit flips at every
position after full placement. No repeated credit for the archive or
either cleanup.

## Limits

These are selected dependency comparisons conditional on target layout.
Compiler configuration, native linking, complete data ownership and full
storage identity remain open. No behavior or gate change. Next trace the
unregistered caller at 0x38c2a40 and compare its complete FDE.
