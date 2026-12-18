# RE-012 #3911 · How does startup install the blocking input forwarder?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base d83cefb1a2. All addresses are ELF VAs. Static analysis only.
One previously unregistered constructor, no gate change.

## Evidence

In the startup FDEs at 0x2af0660 and 0x2cbbbe0, instructions at
0x2af28dd and 0x2cbdf6d call through 0x64e74b0. The relative relocation
selects 0x5a79040..0x5a79378. The [checker](check.py) decodes both
callers from their FDE starts and checks those two sites. This is a
bounded check of incoming calls.

* At 0x5a79064 the request is 0x820 bytes. The final 32 bytes are
  zeroed. At 0x5a7912a the request is 512 bytes with flags 7. The
  failure path passes alignment 128. After the copy and locked reference
  increment, a 24-byte allocation receives the words 1, 1 and 0.
  The next locked increment shares this meter across both ends.
* The result at rsp+0x60 contains the two owners and the 16-byte
  label `forwarded in msg` at 0x455280. The closure starts at rsp+0x80.
  Its first two inputs contribute 32 and 80 bytes. At 0x5a79212
  the new output starts at capture offset 112, followed by the same
  meter, label, length and the word 5000. The four allocation
  failures pass distinct size/alignment pairs to slot 0x64df490.
* At 0x5a79269 a second memcpy copies the 152-byte closure.
  At 0x5a79285 slot 0x64e1750 resolves to the
  [thread launcher](../RE-008-node115-panic-exit-paths/README.md)
  at 0x15d63c0. Its operands include `in_msg forwarder` at 0x455570
  and table 0x64b8df8. Both the table and the cleanup call at
  0x5a79306 select the [same drop](../RE-012-i3911-forward-capture/README.md)
  at 0x5a5ba50. The table gives size 152, alignment 8 and the
  [blocking loop](../RE-012-i3911-b-forward/README.md) at 0x5a35480.
  The success path returns the 32-byte endpoint. On launch unwind
  the landing pad at 0x5a792f6 releases that endpoint at 0x5a79310.

The transport allocation follows the paired channel endpoints, worker
table and metered sends. The exact original module is unknown.
[The Rust probe](start.rs) models a Tokio unbounded channel of 64-byte
Task values, an Arc counter, and the Links prefix of the second input.
The meaning of the trailing 24 bytes, the use of 5000, the counter's
Rust type and the original message declarations remain inferred.
[launch.rs](launch.rs) models only the external call boundary.

## Comparison and controls

The complete 824-byte STT_FUNC equals 737 target bytes raw. All 720
bytes outside 26 four-byte PC32, PLT32 and GOTPCREL fields agree.
The [records](records.json) retain original bodies, raw differences,
source RELAs, both vtable relocations and 16 distinct destinations.
The comparison binds each field at a decoded instruction boundary,
checks both literal values, the memcpy dynamic import and relative
slots, and computes displacements from the destinations. Placement
reproduces 824/824 bytes. Flipping the low bit independently at every
target position fails the comparison. The FDE extent, CFI including
padding, and 84 LSDA bytes agree. CIE, PC and LSDA references depend
on placement and are excluded from the CFI comparison.

With the same four codegen units, constructing the two endpoints
directly in start instead of returning a pair produces 812 bytes.
The endpoint spills use rsp+0x50 and +0x58 and one panic-in-cleanup
edge disappears. With the pair and one unit, the size matches but
initialization stores change order, leaving 650 raw and 633 of 720
non-relocation bytes equal. Both controls are saved in full.

Only the constructor is credited. The following edges are bound by
role and destination. Their bodies differ in this build.

| Callee | Rebuild bytes | Target bytes |
|---|---:|---:|
| Capture release 0x5a5ba50 | 134 | 123 |
| Metered input release 0x5a56dc0 | 90 | 84 |
| Receiver release 0x5a3b0b0 | 498 | 482 |
| Sender release 0x5a3a4a0 | 181 | 171 |
| Channel allocation cleanup 0x5a442b0 | 196 | 209 |
| Links release 0x5a3aaf0 | 259 | 240 |
| FnOnce entry 0x5a35480 | 1796 | 2760 |

Allocator, supervision, unwind runtime and transitive callees remain
outside this comparison. The next question is whether the two list
pop calls in the worker can remain out of line with the parking loop
inlined. Whole-component ownership and identity remain open.

## Reproduce

From the repository root on Linux x86-64 with Python 3.12.3, Capstone
5.0.7, pyelftools 0.33 and rustc/Cargo 1.95.0. [build.sh](build.sh)
uses the locked frame-send dependencies, Tokio 1.53.1, tikv-jemallocator
0.6.0, batch-17 messages and the consensus Links probe. ThinLTO,
opt-level 3, checked overflow. The two probe builds share dependencies.
Neither probe nor any captured binary runs.

```sh
d=research/work-items/RE-012-i3911-forward-start
w=work/i3911-forward-start-replay
bash "$d/build.sh" "$w"
python3 -B "$d/check.py" "$w" >"$w/offline.log"
diff -u "$d/offline.log" "$w/offline.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B -m unittest discover -s tests -p test_transport_b_forward_115.py -v
python3 -B tools/byte_window_overlaps.py
```

Add `--register` to the checker to invoke the channel-forwarder worker
registration function, then run `make catalogue`.
