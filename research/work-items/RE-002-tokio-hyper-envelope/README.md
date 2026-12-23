# RE-002 #11387 #3929 · Tokio send and sender cleanup for Hyper request envelopes

Foundation, vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference 48b150918c. All addresses are ELF virtual addresses.
Static ELF comparison only. The [probe](https.rs), [driver](hdriver.rs)
and captured node were never run.

## Evidence and comparison

Using the [TLS probe's lock](../RE-002-tls-shutdown-conversion/Cargo.lock),
compile a Hyper client in a separate library. Its Tokio 1.53.1 MPSC
producer and sender drop replace two existing same-extent candidates.
[records.json](records.json) includes FDEs, two direct E8 sites per root,
symbol names, raw and fixed comparisons, field destinations, CFI and LSDA.
[bodies.bin](bodies.bin) concatenates two unlinked compiler sections in
the order below. No bytes are filled from the capture.

| Function and complete extent | Example call | Raw equal before and after | Fixed equal |
| --- | --- | --- | --- |
| chan::Tx::send 0x14e2080..0x14e22ea | 0x15afb06 | 578 to 586 of 618 | 586/586 |
| UnboundedSender drop 0x16f2b70..0x16f2ddb | 0x16f1515 | 566 to 587 of 619 | 587/587 |

The send moves 0x120 bytes into one of 32 slots and the block metadata
starts at 0x2400. The old Tokio 1.45.1 candidate has a locked AND at
+527, while 1.53.1 and the target clear a register and use XCHG. Eight
fixed bytes differ. The prior sender drop already used Tokio 1.53.1
with Hyper 0.14.29. All 21 fixed differences have source byte 0x25
against 0x24, consistent with the change from a 296-byte to a 288-byte
payload. The new drop's symbol names the Hyper request/response Envelope.
This is evidence for compatible layout and wake logic. Feature sets,
other dependencies and consumers differ between probes, so it does
not establish a unique upstream release or fork patch.

The eight four-byte fields per root cover GOTPCREL, PC32 and PLT32.
CFI matches after trailing zero padding and the LSDA bytes agree.
The send's cleanup at +600 reaches the qualifying 142-byte Envelope
drop at 0x14d4620. Both sender release edges go through 0x64dfde8 to
the same qualifying 164-byte Arc drop at 0x2e8a390. The Location objects
at 0x64009e8 and 0x6409380 resolve to Tokio sync/mpsc/block.rs line 361,
column 36. The compiler path has a different prefix and length.
The replay checks both paths, lengths and coordinates independently.

## Negative and boundary controls

* At four library codegen units, send is 226 bytes and the sender drops
  are 171 or 213 bytes. The driver stays at 16 units.
* The identical send section also qualifies at 0x16f6460. Its +600
  destination there requires a 101-byte drop at 0x16f1eb0. Leave this
  twin uncredited. The two selected entries total 1,173/1,237 raw and
  1,173/1,173 fixed. No helper or twin credit.
* Reject a one-byte shift, each fixed-byte bit flip and omission of each
  field. Retain the earlier HSE and HSE3 rows under prior_candidate.

The indirect waker, allocator, panic and deeper cleanup bodies, callers
beyond the recorded sites, original graph, exact link placement and CIE
identity remain open. No gate change. Next seek a client partition
that retains the 618-byte send and the shorter cleanup together.

## Reproduce

Repository root, Linux x86-64, rustc 1.95.0, Python 3.12.3, pyelftools
0.33, Capstone 5.0.7. Reuse both independently built dependency sets
from the [shutdown comparison](../RE-002-tls-shutdown-conversion/README.md).
Hyper 0.14.16 with stream, hyper-tls 0.5.0, bytes 1.11.1 and
tikv-jemallocator 0.6.0. Release opt-level 3, overflow checks, ThinLTO.
[offline.log](offline.log) records repeated candidate bytes, control
extents and helper comparisons.

```sh
set -e
p=research/work-items/RE-002-tokio-hyper-envelope
(cd "$p" && sha256sum -c MANIFEST.sha256)
bash research/work-items/RE-002-tls-shutdown-conversion/build.sh
bash "$p/build.sh"
python3 "$p/compare_queue.py" >work/tokio-envelope-115/replay
diff -u "$p/offline.log" work/tokio-envelope-115/replay
python3 "$p/register.py"
```
