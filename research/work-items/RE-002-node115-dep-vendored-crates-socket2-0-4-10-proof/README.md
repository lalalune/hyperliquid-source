# RE-002 #3929 · socket2 0.4.10 in the #115 Hyper client

Tested base `7f21f18d2f99514a8d8d5c84635931ecb883bada`. Linux AMD64 node
#115 SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static offline analysis only. This packet adds a verifier, deterministic log,
this account and their manifest. No registry or gate edits.

## Question and result

Can we predict the socket interface displacements in the existing Hyper
client object without using the client target operands as bindings?
The [older attribution](../RE-002-node115-socket2-version-callers/) called
this caller uncompared and counted 3,232 bytes. The actual .eh_frame FDE
at 0x11b6988 ends at 0x2e7e7ed exclusive, giving 3,229 bytes from 0x2e7db50.
The [registered ThinLTO probe](../RE-002-i3929-elf-http-read/) already
qualifies all 2,741 bytes outside 122 fields and compares import names.
The [override study](../RE-002-hyper-override-socket/) also qualified
the helper. The new result is a forward placement check on 23 fields,
including both previously nonlocal panic data references, and a rebuild
with the client probe's libc pin.

| Range or set | Raw differences | Differences after prediction |
| --- | ---: | ---: |
| Entry through success jump [0x2e7db50,0x2e7dc83) | 20 | 0 |
| Raw fd panic tail [0x2e7e571,0x2e7e58a) | 12 | 0 |
| All 23 selected fields including these two regions | 92 | 0 |
| Whole client FDE | 482 | 390 |

Coordinator candidate for partial placement on the existing Hyper row only.
The two regions are nested in it. No additional byte credit. Six bytes in
the remaining 99 fields agree raw by coincidence or layout. The log lists
all remaining offsets, including tracing, allocation, drops and unwind
edges. This test makes no new LSDA, full link or dynamic binding claim.

## Observations and inference

* [Build provenance](../RE-002-build-provenance/provenance-115.json)
  records the versioned directory. The [vendor inventory](../RE-002-node115-vendor-inventory/)
  records only src/socket.rs there. Its coordinate test also accepts
  the competing older release by line bounds. The compiler produces
  socket.rs 105:17 and a 45-byte message. A unique .rodata message,
  unique vendor path and matching RELATIVE-backed Location predict the
  two PC32 fields. The source panic symbol selects the independently
  [placed std body](../RE-002-node115-std-table-link/) by name and
  verified hash, then its unique .got RELATIVE slot. The 25-byte object
  tail occurs once in the saved unlinked caller. The sign branch reaches it.
* The verifier decodes all 628 instructions and checks local branch
  boundaries. On the fall-through path socket uses family 2 or 10,
  type 0x80001 and protocol 6. The -1 check precedes the sign guard.
  F_GETFL precedes conditional F_SETFL with O_NONBLOCK. The duration
  sentinel at config +0x68 bypasses keepalive. Otherwise SO_KEEPALIVE
  precedes the direct call with time set, interval absent and retry tag
  zero. These interpretations agree with the [prior contract](../RE-012-keepalive-source-115/).
* Six unique GLOB_DAT names predict 19 client calls. The compiled helper
  has four GOTPCREL fields and 12 raw differences at the client candidate.
  Exhaustive prefix search then full placement gives two exact 227-byte
  FDEs. The disjoint server caller with sockref.rs 89:9 selects 0x5c68520.
  Assuming one distinct copy per release leaves 0x5c68610 for the client.
  This is conditional attribution. The caller PLT32 field tests that
  prediction. Identical helper logic alone cannot distinguish releases.
* The client comparison uses only saved source bytes and source relocation
  metadata for predictions. It ignores recorded raw operands, destinations
  and GOT targets. Values are computed as S + A - P and compared directly.
  Substituting the server helper misses two bytes. Flipping bit zero in
  a copy of the actual Location displacement fails exactly field +2603.
  No node code runs or is rewritten.

## Inputs and replay

[Hyper harness](../RE-002-i3929-p01-hyper-fork-client/harness/) models
a private fork with patched Hyper 0.14.16. Its lock and the inventory
agree with the retained MIT socket2 archive. The verifier checks the
lock hash, archive SHA-256 and vendored libc 0.2.191 tree against its
offline lock. It compiles serially with rustc +1.95.0, opt-level 3,
overflow checks, one codegen unit, libc std and socket2 all. The exact
argv is in verify.py. This differs from the earlier 0.2.149 helper
experiment. The Hyper object is reused from bodies.bin, not rebuilt.
These pins are experimental. Neither original Cargo resolution nor
absence of private socket2 changes elsewhere is established.

Run at the repository root with the installed Python and Capstone.
The first two checks passed on the base. Boat reported a missing Git
object during automatic update. The local origin/main at 668936e31c
had no diff in the client packet or this packet's initial path.

~~~sh
make doctor
make verify
p=research/work-items/RE-002-node115-dep-vendored-crates-socket2-0-4-10-proof
python3 -B "$p/verify.py" >work/socket2-replay.log
cmp "$p/offline.log" work/socket2-replay.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
git diff --cached --check
~~~
