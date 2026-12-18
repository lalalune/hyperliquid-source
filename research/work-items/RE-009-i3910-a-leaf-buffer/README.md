# RE-009 / #3910 — lower snapshot leaf buffer

Target Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Component storage; worker storage-a. Base cffd7fdab3. Addresses are ELF VAs.
This continues the lower constructor census; no address is >= 0x4000000.

## Evidence

Change types: non-ui

Proof of change: independently compiled `BufWriter::with_capacity` reproduces
all 100 non-relocation bytes of the complete 116-byte FDE at 0x141ad30.
102/116 raw bytes agree; the four four-byte GOTPCREL fields are the only
normalized operands. `rebuilt.hex` contains unmodified linked Rust output.
The window is attributed to dependency rust-core, not first-party storage.
No target operands are written into the source or linked output, and no twins
are credited. Source STT_FUNC size and source/target FDE extents are checked.

The opaque writer has size 1912 and alignment 8. This recovers only the
constructor's move, not the writer type or its Write implementation. Its
probe Write methods deliberately panic and are never called or credited.
There are no literal or vtable references inside the compared helper.

Every call is bound separately in records.json: target GOT 0x64df498 resolves
to 0x141e264 (raw_vec::handle_error), 0x64df480 to 0x6355830 (_rjem_malloc),
and 0x64df508 to imported memcpy. The fresh source ELF independently resolves
its slots against relocation symbols. The two error sites share the same
callee. This is a relocation-qualified body comparison, not transitive
allocator, libc, error-path or whole-ELF equivalence.

Caller observations: 0x14193f0 and 0x14196d0 inline a 32768-byte allocation
and write that capacity into the buffer. 0x3d5e820 passes 32768 directly to
0x141ad30. callers.json pins the complete three caller FDEs; verify.py checks
their hashes, bounds and capacity/call relationships. helper.asm and
caller.asm retain GNU objdump static output. No full caller match is claimed.
BLAKE3 state initialization and writer identity remain unresolved here.

The real `SnapshotRoot::buffered_leaf` now constructs the boxed 32 KiB
buffer, accepting a caller-supplied writer. Rust tests check empty capacity,
32767/32768/32769-byte transitions and retention after an underlying write
error. This API does not claim reconstruction of hash initialization.

Test results: check.sh rebuilt with rustc 1.95.0 (59807616e 2026-04-14),
edition 2021, opt-level 3, ThinLTO, overflow checks, 16 codegen units,
--emit-relocs and tikv-jemallocator 0.6.0. All dependencies are existing
licensed path patches; Cargo.lock has no registry URLs (#11387 / RR-03).
Seven Python controls pass, including all 116 single-byte target mutations,
redirected GOT callees/import, expanded masks, truncated source, changed
source, and caller corruption. Offline node115-db tests pass. Nine prior
constructor controls also pass; their manifests refresh the shared source
pin following this additive API change. No prior comparison bytes changed.

Runtime logs: offline.log records live compilation, archived comparison,
Python controls and actual Rust tests. Neither captured binary nor the probe
main was executed. Repository-wide check results are in validation.log. make verify, reproduce
and catalogue-check pass. The complete make test run was interrupted after a
missing local FDE index failure; make fde-index then regenerated that index
and the failed ABCI closure test plus three storage suites passed. The full
3,444-file suite is not claimed to pass; its partial raw log is retained.

## Reproduce

```sh
sh research/work-items/RE-009-i3910-a-leaf-buffer/check.sh
(cd research/work-items/RE-009-i3910-a-leaf-buffer && sha256sum -c MANIFEST.sha256)
```

Python 3.12.3, GNU objdump 2.42 and the existing ELF/FDE parser from the
snapshot-vectors packet provide static inspection. --build --generate can
refresh the source archive; ordinary --build checks live and archived output
separately. Zero-overlap verification prints nothing and exits zero.

## Gaps

One dependency helper window is added, no first-party window and no gate.
Storage identity remains false. The three complete leaf constructors, their
hash initialization, descriptor builder 0x2b7f5b0, checkpoint selector
0x25d3f20 and blocking point task 0x2b2be60 remain incomplete. Whole-component
formats, data/vtables, native library closure and unwind identity remain open.
The known inventory is not a complete denominator.
