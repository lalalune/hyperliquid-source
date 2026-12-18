# RE-012 #3911 · What releases the blocking forwarder's receiver?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 73c2ce47b6 with the sibling owned-lock replay. Static ELF VAs.
Only the 123-byte capture is registered here. No gate change.

## Evidence

At 0x64b8df8 the relocated destructor is 0x5a5ba50, followed by size
152, alignment 8 and the [forwarding routine](../RE-012-i3911-b-forward/README.md)
at 0x5a35480. That routine calls this destructor at 0x5a35dbe and
0x5a35f1c. The other checked call is 0x5a79306 in 0x5a79040.
This pairs the destructor with a specific transport capture, independently
of the consensus types used to model it.

[The earlier consensus probe](../RE-008-node115-consensus-composite-drop-5a5ba50/README.md)
got 128 bytes for a 123-byte FDE. It used an opaque first release.
[forward.rs](forward.rs) uses a real Tokio unbounded task receiver
at +0, its counter at +8, Links at +32 and the counted output at +112.
Both channel ends use the same 64-byte Task. The no-drop words, type
names and exact Rust field grouping are inferences.

The [records](records.json) isolate the five extra bytes. With ordinary
imports the 128-byte control has an LSDA entry for +26..+32, the
Arc slow call, targeting a separate cleanup at +60. With forced imports
the entry disappears. The receiver call at +7 now unwinds to +65 and
Links at +36 to +60, exactly as in the native table at 0x3e7fe0.
This reproduces the target cleanup boundaries without adding an
artificial panic. It does not establish the original compiler options.

The first call reaches 0x5a3b0b0. It sets the closed flag at +440
and sets the low bit at +448. The two pop calls at +249 and +313
target 0x5818e00. Each drain loop checks the first word, subtracts
two from the permit word for a message, checks again and calls
0x5a4c620 to release a task. The unwind guard goes to 0x5a47090.
The receiver and output use slot 0x64e6f00 for channel release.
The capture and both sender drops use slot 0x64e6eb0 for the meter.
The slots resolve to 0x5a8d900 and 0x5a8c0f0 respectively.

## Compiled results

| Complete FDE | Raw equal | Equal outside RELA | LSDA bytes equal |
|---|---:|---:|---:|
| Capture 0x5a5ba50..0x5a5bacb | 91/123 | 87/87 | 32 |
| Links 0x5a3aaf0..0x5a3abe0 | 207/240 | 200/200 | 44 |
| Output 0x5a56e20..0x5a56efe | 202/222 | 194/194 | 32 |
| Receiver 0x5a3b0b0..0x5a3b292 | 442/482 | 430/430 | 64 |

The first three come from one build with six codegen units. Its receiver
is 468 bytes. The fourth uses [receiver.rs](receiver.rs) with three
units and only the receiver and task drop roots. Each build reproduces
twice. The negative 468-byte and 128-byte bodies are retained.
The [comparison](check.py) excludes only four-byte compiler PLT32
and GOTPCREL fields with addend -4. It checks every destination and
GOT value, the complete STT_FUNC and FDE extents, call-frame instructions
including padding, and exception tables. It rejects a low-bit flip at
every byte, including the call operands. No code is transplanted.

Links and output were already registered by consensus. The Tokio receiver
is supporting evidence for the unresolved batch-18 Task helper and gets
no transport credit. The full forward loop, other vtable entries, nested
release bodies, original message definitions and one build matching all
four functions remain open. Next isolate the missing receiver tail call
in the combined build.

## Reproduce

From the repository root on Linux x86-64 with rustc/Cargo 1.95.0,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. The [build](build.sh)
uses the frame-send lock, Tokio 1.53.1, tikv-jemallocator 0.6.0, batch
17 messages and the earlier Links layout. ThinLTO, opt-level 3, checked
overflow and inline threshold 225. No captured or probe executable runs.
Rustc succeeded with force-import-all and reported failures importing
external declarations, including syscall and allocator functions.
The records count diagnostics by symbol. Full logs stay in the work
directory. The control omits only force-import-all.

```sh
d=research/work-items/RE-012-i3911-forward-capture
w=work/i3911-capture-replay
bash "$d/build.sh" "$w"
python3 -B "$d/check.py" "$w" >"$w/offline.log"
diff -u "$d/offline.log" "$w/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B tools/byte_window_overlaps.py
```

To reproduce registration add `--register` to the comparison, then run
`make catalogue`. It uses the existing channel-forwarder registration
function for the transport shard and index digests.
