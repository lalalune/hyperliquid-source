# RE-002 #3929 · Listener timer polls and exception tables

Foundation, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `27b8d7c8bbd3159770b24fa03445f4e454a5f7b2`.
Can Rust reproduce the extra cleanup entries seen in the
[unwind trace](../RE-002-node115-elf-poll-unwind/README.md)?

## Evidence

Change types: non-ui

Proof of change: The [probe](timer.rs) switches only the inner wait
between an async function and a function returning an async move block.
Both variants construct the duration and Sleep inside the future.
Retaining the outer poll address alone lets rustc inline the wait. Retaining
both poll addresses also produces the standalone inner poll. Neither build
runs the probe. The control reproduces the complete 953 and 772 byte object
hashes in [the earlier packet](../RE-012-node115-listen-bind/README.md).
The candidate produces all three complete extents and their LSDA bytes.

| ELF VA | Control | Candidate and FDE | Raw equal | Equal outside RELA | LSDA VA and bytes |
|---|---:|---:|---:|---:|---|
| 0x2a90a50 | 953 | 955 | 853 | 847/847 | 0x255d04, 76 |
| 0x2c7f360 | 953 | 955 | 853 | 847/847 | 0x2708b4, 76 |
| 0x5a2f760 | 772 | 784 | 719 | 700/700 | 0x3e3eac, 68 |

The inline LSDA now assigns the call at +0x201 to +0x37c. The separate
one routes +0x190 to +0x2e2. Both pads jump to the next instruction. The
separate poll emits two calls to _Unwind_Resume at +0x2ee and +0x305.
These paths explain why the control cannot be aligned by trimming bytes.

[Records](records.json) retain each STT_FUNC, object and control hashes,
raw differences, exception bytes, source RELA and reference triples
(field offset, PC-relative destination VA, destination after GOT resolution).
The comparison masks only four bytes per PC32, PLT32 or GOTPCREL field.
The two inline targets share the first 955 bytes of [the object bundle](bodies.bin).
The standalone poll follows at offset 955. All 48 call destinations agree
with the prior FDE trace. The signed i32 tables at 0x603368, 0x603378,
0x60af90, 0x60afa0 and 0x938f64 dispatch to the same 20 offsets obtained
from the object PC32 addends minus each entry's offset within its table.

Test results: [Offline log](offline.log) covers two builds, packet replay,
corruption controls and the existing listener tests. The controls change
each object byte, shift every text relocation, substitute the old inline
exception table and redirect a jump entry.

Runtime logs: [Local output](offline.log) from static ELF reads, compilation
and synthetic or loopback tests. No captured program ran.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, pyelftools 0.33,
Capstone 5.0.7 and rustc 1.95.0. [Build flags](build.sh) select ThinLTO,
opt-level 3, unwind and overflow checks. The locked net-utils async-tcp
build supplies its vendored Tokio 1.53.1. Use fresh output directories.

```bash
set -eu
p=research/work-items/RE-002-node115-elf-timer-polls
(cd "$p" && sha256sum -c MANIFEST.sha256)
for d in a b; do bash "$p/build.sh" "$PWD/work/elf-polls-$d"; done
python3 -B "$p/replay.py" work/elf-polls-{a,b}
python3 -B -m unittest -v tests/test_elf_timer_polls_115.py
CARGO_TARGET_DIR="$PWD/work/elf-polls-a" cargo +1.95.0 test --offline --locked --manifest-path src/net-utils/Cargo.toml --features async-tcp --lib tcp::listener::tests
```

Replay without arguments uses the retained extracts. Pass --write with
the builds to regenerate the two evidence files. The source form is a
sufficient reconstruction, and other forms could compile identically.
The probe leaves the production listener unchanged. Caller location
coordinates, final link placement and the helper bodies remain separate
questions. Next compare the timer drop callees at 0x2abc7e0, 0x2ca0790
and 0x5a52490. No component gate changes.

## Census regression control

At faa693ceea24fe31fc449cb54c1f9d5a3767329f the first-party census test
failed while checking this batch. Its universal qualification assertion
contradicted the [aligned greeting decoder](../RE-012-node115-transport-greeting-decode/README.md)
registered by c569c9eb8. The 414-byte candidate has 34 differences outside
relocation fields. Upstream fce01bf94 checks that decoder's
hashes, counts and differing offsets. This batch retains that check and
requires all three timer extents and their unmasked counts.
No new mask or decoder credit. Replay with
`python3 -B -m unittest tests/test_first_party_byte_census_115.py tests/test_transport_greeting_decode_115.py`.
