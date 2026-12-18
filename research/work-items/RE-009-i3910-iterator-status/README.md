# RE-009 #3910 · Iterator status after the slot scan

Storage allocation, published rocksdb 0.21.0 dependency. Linux x86-64 node
#115, SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 53e331988e. Static only. This identifies the status and
error ownership left open by the [prefix scan](../RE-001-i11358-w13n5-storage-prefix-scan/README.md)
and checks the [consumer](../RE-009-i3923-abci-lthash-erase/README.md).

## Evidence

Addresses are ELF VAs. The call at 0x3c27d33 enters 0x3d4a1f0. After
saving the row vector, the scan calls 0x46f4390 at 0x3d4a4dc, passing
the iterator at rsp+0xf8. The complete 232-byte function ends at
0x46f4478 exclusive. [census.json](census.json) retains caller bytes,
dispatch destinations, object bytes, frames and every binding.

The compiled DBRawIteratorWithThreadMode::status reads the handle at +56
and calls rocksdb_iter_get_error through 0x64e50d8. A null error pointer
takes 0x46f43fe and returns the high-bit sentinel. Otherwise strlen and
String::from_utf8_lossy produce either an owned string or a borrowed
slice. The borrowed path copies nonempty input and uses pointer 1 for
zero length. At 0x46f4450 the normal error path frees the C string, even
when the Rust copy is empty. Allocation failures diverge.

The scan compares the status word with 0x8000000000000000 at 0x3d4a4f0.
Equality keeps tag 5. Otherwise it moves three words of owned error
and sets tag 3 at 0x3d4a521. Both paths store the row vector at output
+32 and the status tag at +0. In the consumer, table 0x7b3784 sends 5
to 0x3c27d8d and 3 to 0x3c27d76. The latter skips zero capacity and
otherwise calls sdallocx via 0x64df4a0 before joining 0x3c27d8d. This
explains why a terminal iterator error can coexist with collected rows
and why this consumer still processes them. Individual row decode errors
use a separate tag. The evidence does not establish how often either
error occurs.

## Comparison

Two clean builds agree on the selected STT_FUNC, original RELA fields,
CIE and FDE. Before placement 200/232 bytes agree, including all 200
outside eight four-byte GOTPCREL fields. Each slot is selected by a unique
dynamic relocation to the named import or the registered child checked
by hash and label. The two handle_error sites reuse a slot. Writing
slot minus field VA minus four gives 232/232 in [bodies.bin](bodies.bin).
FDE 0xef8f78 and the object share range and CFI after resolving PC and
CIE references and allowing four extra trailing DW_CFA_nop bytes in
the object. Plain zR CIEs agree. Neither FDE has an LSDA.

The same build emits DBWALIterator::status at 231 bytes with
rocksdb_wal_iter_status as its FFI entry. The comparison rejects this
alternative by extent, a shifted entry, truncation, a bit change at each
placed byte and a displacement change at each field.

## Reproduce

From repository root on Linux x86-64, use Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, rustc 1.95.0 (59807616e), LLVM 22.1.2, libclang, GNU nm
and an offline Cargo cache. [build.sh](build.sh) reuses the
[table delete](../RE-009-node115-db-table-delete/README.md) manifest,
lock and bindings-only patch. It uses release ThinLTO, overflow checks,
four final codegen units and tikv-jemallocator. Generated bindings have
naming warnings. The link allows unresolved native symbols. Neither probe
nor captured program runs.

```sh
p=research/work-items/RE-009-i3910-iterator-status
for i in a b; do
    bash "$p/build.sh" work/st18$i >work/st18$i.log 2>&1
    python3 -B "$p/census.py" work/st18$i >work/replay18$i.log
    cmp "$p/offline.log" work/replay18$i.log
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation used `--write` on the first replay, then `--register`
and `make catalogue`. See [offline.log](offline.log). The replay uses
the existing account batch symbol reader and archive placement ELF reader.

## Limits

One dependency function only. The selected xrefs do not establish every
caller. Native linking, imported implementations, allocator identity,
other data and vtables, complete scan reconstruction and full storage
identity remain open. No gate change. Next compare the 1,097-byte scan
itself, especially the grow call and exceptional row cleanup.
