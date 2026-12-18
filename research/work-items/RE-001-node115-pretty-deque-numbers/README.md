# RE-001 #3929 · Pretty JSON deque callbacks with outlined u64 writers

Linux x86-64 node #115, artifacts/node/115/hl-node, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 6e99ebf176. Static only. Foundation allocation, rust-core
dependency. No gate change.

## Evidence

What distinguishes the two 382-byte functions adjacent to the shared
queue ID callback? Empty-attribution s3 ledger rows 69104 and 69105
are separate complete .text FDEs. Half-open ELF VAs below. File
offsets in this range equal VA minus 0x1000.

| Callback | Caller | Call sites | Outlined writer | Digit table | Raw equal |
|---|---|---|---|---|---|
| 0x3d534c0..0x3d5363e | 0x4615140 | 0x461523c, 0x461526f | 0x43cdf40 | 0x7d323d | 354/382 |
| 0x3d53640..0x3d537be | 0x4665b40 | 0x4665c8c, 0x4665ccf | 0x37be790 | 0x7a1643 | 353/382 |

The AgentTrackerCompact serializer at 0x3be9d50 addresses +0xd8 and
loads address_to_nonce_set from 0x7bad37 at 0x3be9e1d. The call to
0x46615a0 at 0x3be9e2c leads to the first caller via 0x46618cd.
The second caller receives the one-byte key r at 0x38cf884 and
0x38d02b4. The key loads at 0x38cf86e and 0x38d029e use 0x7a03fc.

Both callers visit two slices with stride eight. Each callback emits
a newline or comma-newline and indentation. The calls at 0x3d535c3
and 0x3d53743 pass the writer and one qword. Each writer uses a
200-byte table of decimal pairs, the itoa/src/lib.rs 224:1 panic
Location and a reserve call to 0x43bd910. The Location addresses
are 0x648c638 and 0x646eb78 respectively. The callbacks share the
serde_json/src/ser.rs 510:42 Location at 0x6479d90.

## Inference and limits

Rust v0 symbols identify core FnMut forwarding for the try_for_each
adapter inside serde_core collect_seq over a VecDeque. The probe
uses distinct u64 newtypes and passes the number by reference to
an outlined serializer. A by-value experiment gave ten stable byte
differences from the order of the two loads before the call. A
compact instantiation in RE-001-node115-pretty-deque-ids instead
gave a 477-byte callback with the copy inlined. The type names
are stand-ins. The full nonce map at 0x46615a0, the meaning of r
and the original Rust type identities remain open.

The two unplaced object bodies are identical. Distinct symbols,
caller paths and writer relocations at +260 establish the two
bindings. Only these two extents are registered. The same build
also matches the 806- and 955-byte callers and both 434-byte
integer writers outside relocations. It checks the three digit
table references in each writer, panic slots, memcpy and Locations.
The reserve and key helpers match outside relocations. Deeper
helper bindings, source path prefixes, vtables, placement and
whole-ELF identity remain open.

## Comparison and replay

Two relocation-qualified windows, zero raw-equal, zero unmatched in
this two-callback scope. 707/764 bytes agree raw and 700/700 outside
sixteen four-byte PC32, PLT32 and GOTPCREL fields with addend -4.
bodies.bin contains compiler output. census.json preserves raw target
bytes, differences, ELF fields, destinations, CIE and CFA programs.
No LSDA. The verifier checks that each stable byte flip breaks the
comparison, each displacement flip changes the destination, a swapped
role fails the symbol check and a shortened unwind range fails.
The Rust test covers wraparound, zero, 9999, 10000 and u64::MAX.

Run at the checkout root in a fresh build directory. Python 3.12.3,
Capstone 5.0.7, GNU c++filt 2.42, Rust 1.95.0 (LLVM 22.1.2).
The script stages Cargo.toml.in and runs two locked offline release
builds with two jobs, ThinLTO, opt-level 3, overflow checks, 16
codegen units, saved temporary objects and v0 symbols. It uses
serde 1.0.229, serde_json 1.0.154, itoa 1.0.11 and the existing
jem_abi probe. No captured execution.

```sh
p=research/work-items/RE-001-node115-pretty-deque-numbers
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 "$p/census.py" work/pretty-deque-numbers --build
python3 "$p/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Initial generation added --write to census.py and --register to
register.py, then ran make catalogue. Next compare 0x46615a0 with
the outlined sequence retained in the index map serializer.
