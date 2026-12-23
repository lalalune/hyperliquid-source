# RE-002 · #11363 · Chrono local time cache in node #115

Foundation, vendored Chrono and Rust std. Linux x86-64 node #115 only,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Starting HEAD `dc3762c37f1a9d3f19940c5e6920c6e19b5dfe07`. Shared HEAD
at replay `c6a201f3d929ab621c6d81e0a853e1f9382fce58`. The baseline
probe, its registry shard, allocator adapter and FDE reader were unchanged
between these revisions. Scope is this packet only.

## Evidence

Change types: non-ui

Proof of change: A fresh Chrono 0.4.38 build binds the 168-byte, eight-aligned
`TZ_INFO` to **.tbss[48,216)**, TP−1584. The [registered probe](../RE-002-node115-std-env-process-probe/)
left the value unidentified. Its hash table generates exactly the same
unlinked accessor bytes, but its first TPOFF32 addend is 56. Subtracting
all three addends from the target displacements gives incompatible bases
−1480, −1584, −1584. Chrono gives 160, 0, 0 and a single base of −1584.
The [previous initialization analysis](../RE-001-node115-lazy-record-state/)
observed the state byte at +160 separately.

The node's PT_TLS begins at ELF VA 0x63f2ba0 with 2848 initialized bytes,
4480 memory bytes and alignment 16. Its .tbss begins at 0x63f36c0.
The [apply flag](../RE-002-node115-abci-apply-flag-key/) accessor at
0x150bff0 returns TP−1592. In the 482-byte FDE at 0x5cc96b0 the load at
0x5cc96c6 supplies TP−1416 for a separate FS-relative access. Assuming
the Chrono object lies between these neighbors, a one-byte lower exclusion
and the upper base admit exactly one aligned fit. The three accessor
operands independently confirm it. The TLS template interval is
[0x63f36f0,0x63f3798). NOBITS contributes **zero file bytes**.

Chrono's `src/offset/local/unix.rs` lines 24–35 use a thread-local
`RefCell<Option<Cache>>`. At 0x16297bd Local::now loads the key at
0x6405998 into RSI, then calls 0x16284d0 at 0x16297d1. The latter calls
[RSI] at 0x16284ea. The source PC32 field names an eight-byte object whose
R_X86_64_64 names exactly the accessor containing the three TZ_INFO fields.
The node's RELATIVE at that slot points to 0x162aed0. The tail jump at
0x162aeff reaches 0x1629300. Its PC32 at +134 names the destructor at
0x16293a0, passed to the registrar via 0x64e0510. The initializer's
16-byte constant at 0x455a10 also matches. These edges distinguish the
cache from other LocalKey specializations.

## Implementation and comparison

All addresses are original ELF VAs. [Records](records.json) retain CIE
addresses, raw FDEs, file offsets, compiler and target bytes, zero-based
differences and every relocation as [offset, type, symbol, addend].

| Start | Complete FDE | Bytes | Raw equal | Equal outside fields |
| --- | --- | ---: | ---: | ---: |
| 0x16297a0 | Local::now | 203 | 163 | 163 |
| 0x16284d0 | LocalKey::with | 219 | 189 | 187 |
| 0x162aed0 | accessor | 52 | 36 | 36 |
| 0x1629300 | lazy initialization | 159 | 142 | 139 |
| 0x16293a0 | destruction | 120 | 108 | 108 |

Before link, 0/5 raw, 5/5 relocation-qualified, 0 unmatched. All 633
positions outside 30 four-byte PC32, PLT32, GOTPCREL and TPOFF32 fields
agree. Raw agreement is 638/753. [Verification](verify.py) checks each
field against the recorded destination and addend. Ordinary destinations
are observed placement inputs. Only the accessor and key are relinked.
Rust LLD consumes the original object with garbage collection, fixed
accessor, key and initializer addresses and the predicted TLS placement.
The isolated TLS segment models just the 1632-byte zero-fill suffix.
Result without masks is 52/52 accessor bytes, 8/8 key storage bytes and
24/24 dynamic relocation bytes. No new registry or gate credit.

Test results: Two serial builds yielded identical four selected objects.
The comparator rejected one bit flip at every one of 753 positions.
Shifting the TLS symbol ±8 changes offsets 4, 23 and 43. Moving the
initializer +16 changes 48 and 49. Moving the key +8 preserves code but
changes the RELATIVE slot. The old addend fails the common-base test.
An exploratory one-unit build with the system allocator emitted 75/95-byte
helpers and a 183-byte Local::now. The successful profile changes both
allocator and unit count, so neither effect is isolated.

Runtime logs: [Offline validation](validation.log) and [raw comparisons](records.json).
No captured or probe executable ran. Repository-wide checks are coordinated
separately. Live PR counts were unavailable offline. No submission.

## Reproduce

From repository root on Linux x86-64, Python 3.14.10, GNU binutils 2.47,
rustc 1.95.0 (59807616e), bundled LLD 22.1.2, taskset and tar.
[Build](build.sh) verifies cached .crate archives against the
[wave 2 lock](../RE-002-node115-thinlto-wave2-census/w2a/Cargo.lock)
pins and directly invokes rustc for num-traits 0.2.19, iana-time-zone
0.1.65, the repository jem_abi adapter, Chrono and the [root](probe.rs).
No Cargo resolution. One CPU, sequential jobs, Chrono split into 16
codegen units, ThinLTO, opt-level 3, overflow checks. New code MIT.
Chrono, Rust and num-traits retain MIT OR Apache-2.0, iana-time-zone
MIT OR Apache-2.0. Only scratch under work/i11363-pair-a is generated.

```bash
set -eu
p=research/work-items/RE-002-node115-i11363-pair-a
w=work/i11363-pair-a
(cd "$p" && sha256sum -c MANIFEST.sha256)
sha256sum artifacts/node/115/hl-node
bash "$p/build.sh"
python3 -B "$p/verify.py" > "$w/replay.json"
cmp "$w/replay.json" "$p/records.json"
readelf -Wr "$w/fit.elf"
objdump -d -M intel "$w/fit.elf"
```

## Results and limitations

This identifies a compatible cache binding. Exact package uniqueness,
the rest of TLS, actual allocator behavior, complete caller data and
helper closure, execution and whole-ELF identity remain open. Next check
the upper neighbor's own TLS symbol and alignment by independently linking
the crossbeam-deque stealer at 0x5cc96b0.
