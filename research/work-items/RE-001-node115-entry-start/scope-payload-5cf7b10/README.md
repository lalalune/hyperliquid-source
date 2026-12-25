# RE-001 / #3929 – Which payload survives scope reporting?

Node runtime to foundation (shared Rust runtime), Linux x86-64 #115 only,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base 2ad4c34ea5eb3990afbdd576fbf28a3dc9d1c94e. New independent MIT
payload.rs and local replay.py, using the sibling scope-release-5ce8660
static readers. No dependency or component source changes.

## Reproduce

From the repository root with work/ present, Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33, GNU readelf 2.42 and rustc 1.95.0 (59807616e, LLVM 22.1.2).

~~~sh
p=research/work-items/RE-001-node115-entry-start/scope-payload-5cf7b10
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/replay.py" >work/payload.log && cmp work/payload.log "$p/offline.txt"
~~~

## Evidence

Change types: non-ui
Test results: offline.txt contains both duplicate object builds per profile,
raw bytes, FDEs, catalogue identities, relocations and controls. Only the
independent rustc --edition=2021 --test payload.rs executable runs.
Runtime logs: offline.txt (static ELF VAs and synthetic checks).
Proof of change: RE-012-panic-exception-payload-115 mapped the take wrapper
and scope-notify-5cfc3e0 stopped its compiled comparison at 0x5cfc4f1.
This connects both ends across the intervening report using the actual LSDA.

At 0x5ce83a2 the packet owner calls 0x5cfc3e0. Its 0x5cfc4e5 GOT call
through 0x64dfe88 reaches [0x5bb19f0,0x5bb1a3f). The class mismatch alone
calls DeleteException before the shared foreign path. The producer LEA
at 0x5bb1992 and take compare use the same marker address. Success saves
+40/+48 before freeing 56 bytes, returns RAX/RDX and the caller preserves
them in RBX/R14. The caller call-site entry ae02 1e d202 00 (ULEB128)
covers [0x5cfc50e,0x5cfc52c), including write and result destruction,
excluding abort. Landing at 0x5cfc532 saves the NEW exception in R15
and passes the OLD pair via RDI/RSI to [0x5cf7b10,0x5cf7b97).
The next entry d502 0b e802 01 selects 0x5cfc548 if that drop unwinds.
Normal cleanup resumes the new exception. This establishes conditional
ownership transfer without claiming the diagnostic actually throws.

## Implementation and comparison

The independent C-unwind ABI model assumes readable records, a valid
destructor if present and nonzero power-of-two alignment for sized storage.
Test doubles record release/delete, replace foreign termination with panic
and exercise 80 cases including unwind, absent destructor and size zero.
Baseline default compilation outlined cold buffer cleanup (104 vs 135 bytes).
With frame pointers for take and cold inlining threshold 90 for dispose,
raw matches are 66/79 and 126/135. Apply only the seven recorded ELF
PC32/GOTPCREL/PLT32 fields as destination minus field VA minus four.
Both full FDE bodies match (214/214), zero masks. The disposal LSDA
matches 12/12. A low-bit flip at each of 226 byte positions fails equality.

## Results and limitations

No new registry bytes or gates. Both dependency windows already exist.
This does not prove original source types, allocator internals, destructor
identity, full unwinder semantics, integrated linkage or the unmatched
notification suffix. Next resolve the reporter's actual vtable and sink.
