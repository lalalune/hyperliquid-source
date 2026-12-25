# RE-001 #3929 / Can one adapter reproduce both complete writer bodies?

Node runtime to foundation, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base d2d0f45654bca03c1f38d91c25326e01a1408794. Independent MIT writers.rs.
Static comparison only. Rust 1.95.0 (59807616e, LLVM 22.1.2), licensed std,
x86_64-unknown-linux-gnu, Python 3.12, Capstone 5.0.7, pyelftools 0.33,
GNU readelf 2.42. Uses sibling scope-release-5ce8660 ELF helpers.

## Reproduce

From repository root with work/ present.

~~~sh
d=research/work-items/RE-001-node115-entry-start/scope-writers-5cf17c0
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 "$d/replay.py" >work/writers.log && cmp work/writers.log "$d/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: 157 fixture paths, both destructor swaps rejected, one bit
flipped per byte of each function, LSDA and compared zero record and text.
Runtime logs: offline.txt includes rustc double build hash, full ELF VA
disassembly, catalogue identities, object bytes and relocation records.
Only rustc --edition=2021 -O --test writers.rs runs as a fake sink.
Proof of change: scope-stderr-5cf3090 obtained 201 and 184 bytes via
write_fmt. Replaying scope-error-5cee460 and scope-bounds-16817e0
confirmed distinct drop arguments and protected intervals. A shared
inlined loop with an addressable Result and a separate value drop
reproduces both vtable targets including the UTF-8 prefix.

| RELATIVE slot | FDE interval, exclusive end | Raw equal | Placed equal | LSDA |
|---|---|---:|---:|---|
| 0x64c6600 | 0x5cf3090..0x5cf3183 | 217/243 | 243/243 | 20/20 |
| 0x64c6608 | 0x5cf17c0..0x5cf1934 | 348/372 | 372/372 | 20/20 |

## Implementation and comparison

Each object uses eight PC32, GOTPCREL or PLT32 fields with known destination
minus field VA minus four. No masks. The pointer helper consumes the
interrupted error at rsp+16 or rsp+32. Nonretry paths move the error
into the adapter after dropping its old word at +8, including replacement
during unwind. The first word is opaque. Zero invokes a standard Write
sink returning zero to obtain the exact 24-byte error record and 28-byte
message. Scripted counts cut inside every UTF-8 width and test errno 4,
errno 5, zero, preservation on success and the remaining byte slice.

## Results and limitations

This is placement at known ABI roles. The local retry wrapper and value
drop differ from the two bodies independently reproduced in scope-error.
The source location differs from the std record at 0x64c6440 even though
the instruction referencing that role matches. Neither helper substitution
nor the differing data is credited. No original types, complete link,
libc behavior, first-party coverage, registration or gate inferred.
Next test whether standard write_all can retain separate drop ABIs
and the exact location in a single compiler context.
