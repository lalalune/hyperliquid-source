# RE-008 #3926 — reconstruct heartbeat setup at 0x5a71ee0

Component `consensus`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline `44136e308d5be1e946fee541968bcb2b684194fb`.
Question: can one constructor account for the 180-second addition,
four empty maps, latency writer, jailing configuration, population and
unwind paths? One complete Rust object function qualifies after relocation.
No other body is counted and no component gate changes.

## Evidence

All coordinates are ELF VAs. The call at 0x2e1babd in
[0x2e1b6b0,0x2e1da0e) uses slot 0x64e87c8 with RDI = RSP+0x1c10
and RSI = RSP+0x1b0. The slot resolves to [0x5a71ee0,0x5a722ec),
a 1036-byte .text FDE. The Location loaded at 0x5a720fe names
`node/src/consensus/heartbeat_tracker.rs` line 59 column 39.
RE-008-node115-heartbeat-query-static retains the disassembly.

* At 0x5a71efa the call uses the same slot as the clock in
  RE-008-i3926-heartbeat-init-5a71aa0. The calls at 0x5a71f1a and
  0x5a71f92 correspond to chrono time overflow and date adjustment.
  EDX is 180 and ECX is zero at the first of those two calls.
  Both range failures and a zero date result select 0x4679d0.
  Its 12 bytes match the compiled NaiveDateTime::MAX. The ordinary
  result is held in the same 12-byte representation.
* Stores from 0x5a71fd7 initialize four 32-byte groups with words
  (0,8,0,0). At 0x5a72050 the input is the 21-byte
  `validator_latency_ema` at 0x93b1d7. The daily-writer inference
  comes from RE-008-line-writer-owners-115. The output occupies 176 bytes.
* The pointer at 0x64e0918 resolves to 0x64f06c0. The state check at
  +0x50 guards an out-of-line Once call. The formatter uses +0x18,
  the empty slice at 0x453aa0 and the 24-byte
  `heartbeat_jailing_config` at 0x93af6e via 0x64b89c0. The 34 format
  bytes at 0x43ec01 include `/file_mod_time_tracker/` and `.json`.
  The formatted string and byte 1 feed 0x57d1dc0 at 0x5a72115.
* The result occupies 88 bytes. The 408-byte aggregate places writer,
  configuration, maps and time at offsets 0, 176, (264,296,328,360)
  and 392. At 0x5a72221 the population call uses slot 0x64e87c0
  resolving to 0x5a71aa0. It receives the aggregate and original RSI.
  Only after that call does the 0x198-byte copy reach the return buffer.

## Implementation and comparison

`ctor.rs` independently models the constructor. A separate path formatter
lets the compiler reuse its result storage for the configuration. A
second entry taking a path keeps the tracked caller location live.
The model uses the actual locked L1Map and chrono dependencies.
Writer, Home and payload types are layout hypotheses. In particular,
the 104-byte value in map C is opaque here. Its row stores have a
separate probe at 0x5a71aa0. The two probes are not linked together.

The local track function models one branch of the dependency.
The test at 0x57d1df0 leads to the defaults at 0x57d1e26, the byte at
input+24 controls the call at 0x57d1e58, and 0x57d1e95..0x57d1ee3
writes the path, 0.15, byte 1, 5.0, two zero tags and an epoch stamp.
Path existence, creation and threshold meanings are inferences. The
external declarations preserve boundaries for the unknown writer,
home, path check, load, persistence and population implementations.
No I/O implementation or final link is supplied or executed.

Both independent builds gave the same `setup` STT_FUNC. Of 1036 bytes,
936 agree raw and 920/920 agree outside 29 four-byte object fields
(PC32, PLT32 and GOTPCREL, addend -4). `bodies.bin` contains the
unlinked Rust body. `census.json` retains every difference and field.
`offline.log` gives symbols, slot resolutions, data, hashes and controls.
Applying the stated target destinations to those fields gives all
1036 bytes. This is a placement check, not an independent link.
The checker verifies the memcpy GLOB_DAT and unwind JUMP_SLOT, four
literal records and the config reference. It checks the std Once
Location and vtable header, with object relocations at +24/+32 and
target callbacks 0x5a353a0 and 0x5a2c040. The probe Location in
ctor.rs differs from the original source Location.

Following the relocated symbols from this same build also reproduces
the two formatters (0x59dbfb0 and 0x5616320, 20 and 19 bytes)
and both 102-byte Once callbacks. Their object frames match. The
formatters share the Formatter::pad slot, while the callbacks reference
the same panic Location and two handler slots. Each callback is checked
through its own vtable entry. None of the four is registered here.
The constructor dependency and six drop helpers have unequal extents in
this model. Their raw hashes and sizes are retained in the log.

Object and target FDE range, CIE, CFA program with padding and LSDA
agree. The nine LSDA entries include landing pads +961 (maps only),
+966 (writer then maps), +943 (whole tracker via 0x5a53da0)
and +1030 (panic during cleanup). The map drops occur in reverse order
at 0x5a722bb, 0x5a722c5, 0x5a722cf and 0x5a722d9.
One bit flipped at each of 1036 positions fails the comparison outside
the fields or the decoded destination check inside them. A short or
extended body fails. Changing the deadline to 181 seconds gives the
same size and relocations but changes byte +49 outside the fields.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0 (59807616e), LLVM 22.1.2,
Python 3.12.3, pyelftools 0.33. The build uses the offline locked
RE-001-node115-foundation-latency-status graph, Cargo.lock SHA-256
`1e6b730935ac37c4f3fc0eb81f3107f60adf88d9889fc6e8fe601cc9b1c97899`,
four units, ThinLTO, opt-level 3 and overflow checks. Only the object
from the static library build is compared.

```sh
set -e
d=research/work-items/RE-008-i3926-heartbeat-setup-5a71ee0
(cd "$d" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/heartbeat-setup-$n
    bash "$d/build.sh" "$out"
    python3 -B "$d/census.py" "$out" > "$out/result.log"
    cmp "$d/offline.log" "$out/result.log"
done
objdump -d -Mintel --start-address=0x5a71ee0 --stop-address=0x5a722ec artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x57d1dc0 --stop-address=0x57d21ff artifacts/node/115/hl-node
```

## Remaining gaps

One of one selected extents qualifies, zero are raw identical.
Private types, file behavior, remaining callee bodies, full vtable contents,
data placement, caller source identity and component closure remain
unproven by this comparison. Next compare the existing-file and
load-failure branches of 0x57d1dc0 with the base component owner.
