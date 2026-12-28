# RE-001 #3906 and RE-002 #11364 · Critical-message state and lock scopes

Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree 0568940ceac. Static ELF analysis and offline compilation.
The question is whether the critical-message initializer and the operation
that invokes it can share one Rust build with exact unwind records.

## The path to the handler

The function at 0x150b310 calls the count scope at 0x150b63f and
the message scope at 0x150b81c. Both normal branches of the latter
reach 0x1544990, at 0x154c04f and 0x154c066. That operation loads the
seventh captured pointer at +0x16. It acquires the mutex at offset 72,
checks the word at offset 80, and on the initialization path calls
through the first pointer. Slot 0x64efeb8 resolves to 0x150c020.
The operation copies 408 bytes of initialized state. At +0x62 a set
first flag skips loading the second, leaving it true. At 0x1544a59
the operation calls 0x1509b70. On unwind it releases the lock before
resuming. The local handler in this build is a probe boundary.

The handler has a direct call at 0x150a5cc into the
[ignore-rule reload routine](../RE-001-node115-critical-rules-reload/).
The 4,485-byte handler itself still lacks a complete code match.
The [plan](plan.tsv) and [placements](placements.json) give the
checked addresses and transfers. All addresses are ELF virtual addresses.

## Which builds reproduce the frames?

In separate builds, the [initializer](../RE-001-node115-foundation-message-init/critical/)
and [locked operation](../RE-001-node115-foundation-critical-operation/)
each end a compiler frame section with four extra zero bytes. The new
[build](build.sh) compiles those probes together with the
[counter](../RE-001-node115-foundation-critical-counts/) in four ThinLTO
units. In unit 3 the initializer frame spans offsets 664 through 707
and the operation spans 708 through 823. Both now agree with #115.
The code bytes before placement are unchanged. Replay keeps the two
separate builds as negative controls and never trims frame padding.
The operation retains its own 408-byte layout witness. Compiling the
probes together does not establish a shared nominal Rust type.

| Node start | Inferred role | Body bytes | Parsed LSDA bytes |
| --- | --- | ---: | ---: |
| 0x150c020 | Initial critical state | 446 | 41 |
| 0x150c1e0 | Initial log state | 33 | 0 |
| 0x1511b10 | Initial count table | 25 | 0 |
| 0x1544990 | Operation under the mutex | 354 | 37 |
| 0x154bec0 | Message scope | 507 | 49 |
| 0x154c0c0 | Count scope | 501 | 49 |
| 0x154c2c0 | Log configuration scope | 537 | 49 |
| 0x154c4e0 | Critical configuration scope | 537 | 49 |
| 0x154cd10 | Held-lock check | 299 | 0 |
| 0x15d2ed0 | Once callback | 212 | 0 |
| 0x15d8450 | Once vtable shim | 212 | 0 |

These eleven entries already had code comparisons. The two additional
tracker cleanup functions at 0x150c320 and 0x150c3c0 match 155 and
267 bytes respectively. They remain classified as library code.

The [earlier callback comparison](../RE-001-i3906-foundation-ownership-lock-init/)
had a 220-byte model. The [lazy-scope build](../RE-001-node115-foundation-lazy-scope/)
emits both 212-byte bodies, each with two compiler names. Replay checks
the four 40-byte tables starting at 0x6401148, with +24 pointing to
0x15d8450 and +32 pointing to 0x15d2ed0. The indirect call at 0x5c87e44
uses +32. Assignment of Rust names to equal bodies remains inferred.

## Data, calls and thread-local storage

The models reproduce the empty table and its control bytes, the default
label, the Rayon worker diagnostic and its formatting string. The two
standard-library caller locations match. The following five probe locations
differ. The compiler records and linked results retain both sides.

| Address | Probe | Node |
| --- | --- | --- |
| 0x63fc1b8 | critical-locks/driver.rs:86:13 | base/src/crit_msg.rs:766:13 |
| 0x63fc1d0 | critical-locks/driver.rs:87:13 | base/src/crit_msg.rs:767:13 |
| 0x63fddc0 | critical-locks/operation.rs:68:10 | base/src/crit_msg.rs:356:19 |
| 0x6401258 | lazy-scope/driver.rs:61:22 | base/src/lazy_mutex.rs:35:29 |
| 0x64015b8 | lazy-scope/lock_id.rs:183:38 | base/src/lock_id.rs:52:49 |

The six thread-local operands use the x86-64 psABI initial-exec to
local-exec relaxation. The four scope sites preserve RAX at -0x488.
The two held-lock sites preserve R14 at -0x1180. Replay checks the
compiler symbols and register encodings and compares the full result,
including all immediate bytes. These offsets are observed placements.
The full TLS layout and all callees remain open.

## Evidence

Change types: non-ui

Test results: [Offline run](offline.log) on Linux x86-64 with Rust
1.95.0, LLVM 22.1.2 and Capstone 5.0.7. Commands from the repository root
follow. The older map helper lockfile did not resolve against the current
base dependency graph. This build uses the locked src/node115-base library
as in the [counter replay](../RE-002-i11364-unwind-sweep-foundation-critical-count/).
The current counter also requires the cadence import. The build supplies
it in the temporary crate. Original packets are unchanged.

```sh
p=research/work-items/RE-002-i11364-unwind-sweep-foundation-critical-locks
bash "$p/build.sh"
python3 -B "$p/replay.py"
python3 -B -m unittest -v tests/test_foundation_critical_locks_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Proof of change: [Compiler records](records.json) preserve unplaced
bodies, aliases, addends, constants, FDE ranges, unwind fields and both
padding controls. The 150 fields comprise 55 slot references, 46 direct
transfers, 43 PC-relative addresses and six TLS relaxations. All 4,085
placed bytes match without masks. [Results](results.tsv) compare the
six unwind fields under the repository comparator. No new code windows
or full-scope milestone changes are claimed.

Runtime logs: [Offline compiler replay and tests](offline.log).
Only the local tests ran. No captured node or visor execution, chain
action, UI work, hardware change or performance claim.
