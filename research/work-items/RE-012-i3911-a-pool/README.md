# RE-012 / Issue #3911 · IP pool ownership and consensus RPC admission

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a3b36188d87ce1d2586de20425b261b58850664f. All addresses are ELF VAs.
The question is whether the observer passed into the registry mutex can
be constructed and released with the stack and unwind layout seen in the
lower transport unit. Only static reads of the capture were used.

## Observations

The server poll at 0x2afa140 constructs the pool at +0x110 through
0x64e7520 with 32 global permits, four per address and the 13-byte
label at 0x60613a. The two paths at 0x2afa5ff and 0x2afa669 copy the
address without the socket port. At 0x2afa691 the same pool is passed to
0x4770f40 via 0x64e7528. Success passes the permit storage to the next
call at 0x2afa749. Failure jumps to 0x2afaa88, references a 42-byte
message at 0x6061c2, reports, unlocks and drops the stream at 0x2afab27.
[The RPC adapter](../../../src/net-utils/src/tcp/admission/rpc.rs) models
this handoff using the real Pool. The diagnostic sink is injected. No
listener, logger or connection task runs. The IPv6 test exercises the
observed conversion branch without claiming that the acceptor supplies it.

The [previous registry candidate](../RE-012-node115-ip-semaphore-constructor/)
had 48 differing stack bytes. The [edition 2024 experiment](../RE-012-node115-pool-constructor/)
already showed the correct layout. In edition 2021 the current tail
expression emits 1,436 bytes. Naming the mutex, lock identity and formatted
acquisition label before building the profile restores the 1,402-byte
extent, all 1,242 non-relocation bytes and the 84-byte exception table.
This is a compiler observation. The original source spelling remains unknown.

The comparison uses the current ip_semaphore.rs, profile.rs and observer.rs.
[Rebuild](rebuild.py) compiles the observer separately, expands the demotion
let-chain for edition 2021, and spells out those three bindings in scratch
space. The ordinary crate retains its edition 2024 constructor. The driver
also retains RecordWriter drop glue so its call remains out of line.
The dependency lock uses the repository's Tokio 1.52.3 and net-utils vendors.
The first snapshot needed an uncached Rayon package. The pre-push check also rejected five registry sources in the comparison lock. All five now resolve to the same versions from repository vendors. The empty-cache rebuild reproduced every recorded byte.

[Records](records.json) index [unmodified object sections](rebuilt.hex) by
decoded byte offset. The target digest, FDEs and full STT_FUNC sizes are
checked independently. The only exclusions from instruction comparisons
are the four-byte fields named by the source ELF relocations. No operand
is placed. The replay checks all 40 constructor operands, the 24-byte
capture and all four method pointers at 0x6496578, including the shared
body for call and call_mut. It checks the three method bodies and the
compute format descriptor at 0x44c834. The panic Location at 0x64c5c68
differs in the Tokio path prefix despite matching line 141 column 9.
The constructor is already registered elsewhere and gets no new credit.

The observer unwind edge at 0x47715e2 reaches 0x4770650. The calls at
0x47706a5 and 0x47706cd and the jump at 0x47706bb all bind the same
Option<DailyLiner> destructor at 0x4770830. Its two field offsets differ
by 0xb0. The empty option skips cleanup. A live writer is released before
the directory and registration. The cleanup edge reaches registration drop
glue at 0x47706e0. Both normal and unwind paths use slot 0x64e10a0 for
the registration destructor. The nine operand bindings and 32-byte LSDA
are checked. Only 0x4770830..0x47708e6 is newly registered, with 146 of
182 raw bytes equal. This is a direct compilation of that type.

The writer callee binds by type and the [independent writer comparison](../RE-012-node115-report-lines/).
Its extent here is 129 against 213. The two unequal bodies are retained
untruncated. No transitive helper identity, complete denominator, gate
change or whole-ELF equivalence is claimed. The next question is the
registry's tree construction and cleanup on promotion.

## Evidence

- Change types: non-ui.
- Proof of change: [Static comparison and controls](verify_pool.py), [raw records](records.json) and [ownership tests](../../../src/net-utils/tests/consensus_rpc_admission.rs).
- Test results: [Offline log](offline.log) for the commands below. The full repository suite runs separately.
- Runtime logs: [Offline checks only](offline.log). Neither captured executable nor the comparison driver was run.

From the checkout root with the vendored dependencies,
use a fresh directory for each compilation. Rust 1.95.0, edition 2021,
opt-level 3, ThinLTO, four driver codegen units, overflow checks and
tikv-jemallocator 0.6.0 are explicit. The tests use the crate's own profile.

```sh
d=research/work-items/RE-012-i3911-a-pool
w=$(mktemp -d work/pool-115.XXXXXX)
python3 -B "$d/rebuild.py" "$w"
python3 -B "$d/verify_pool.py" "$w"
python3 -B -m unittest discover -s tests -p test_transport_a_pool_115.py -v
cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp,tokio-permits
python3 tools/byte_window_overlaps.py
(cd "$d" && sha256sum --quiet -c MANIFEST.sha256)
```
