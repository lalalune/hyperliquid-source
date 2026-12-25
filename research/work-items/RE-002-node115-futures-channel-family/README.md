# RE-002 #11389. Bounded channel queue and disconnect placements

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation. Preserve the 23 vendored-crates owners and the rust-alloc
owner of 0x15c2db0. Which of the previously partial bounded-channel
sections can be placed from other code and data?

## Results

All 24 complete .text FDEs match without masks after assigning the
compiler's 234 four-byte fields. The [previous candidates](prior.json)
include partially linked sections. The table distinguishes those
from the unplaced compiler bytes used here.

| Function | FDEs | Earlier equal | Compiler equal | Fields | Placed |
| --- | ---: | ---: | ---: | ---: | ---: |
| Disconnect Map cleanup | 11 | 913 | 913 | 55 | 1,122 |
| Queue drop | 2 | 250 | 238 | 8 | 270 |
| Map poll | 1 | 155 | 155 | 14 | 209 |
| Queue pop_spin | 5 | 1,160 | 1,060 | 65 | 1,320 |
| Bounded Arc release | 1 | 271 | 243 | 8 | 275 |
| Stream poll | 1 | 514 | 470 | 16 | 534 |
| Longer stream poll | 1 | 474 | 474 | 16 | 537 |
| Receiver drop | 1 | 671 | 607 | 26 | 709 |
| Longer receiver drop | 1 | 608 | 608 | 26 | 712 |
| Total | 24 | 5,016 | 4,768 | 234 | 5,688 |

The gain over the previous registered bytes is 672. Before placement
all 4,752 literal bytes and 16 zero bytes in compiler fields agree.
[Unplaced](bodies.bin) and [placed](placed.bin) pools use increasing
virtual addresses. [Records](records.json) preserve all three comparisons,
compiler references, assignments, controls, prior body identities and
individual shifted-target checks. This result is specific to these
FDEs at their observed addresses. The 11 wrapper destinations use the
proximity inference described below.

## Source controls

The [disconnect library](../RE-002-node115-futures-disconnect/lib.rs)
uses futures-channel and futures-util 0.3.31 with an empty channel
payload. Compile it as an rlib and link it into two separate probes.
Use rustc 1.95.0 on Linux x86-64, release opt-level 3, overflow checks,
16 codegen units, saved compiler temporaries and ThinLTO on the binary.
Take unmodified complete sections from the emitted probe object files.
The [first entry point](../RE-002-node115-futures-disconnect/main.rs)
uses the system allocator. The [second](main.rs) uses the existing P01
tikv-jemallocator. No executable is run and no later IR pass is applied.

The allocator change moves the queue drop from 121 to 135 bytes, the
pop helper from 250 to 264 and the Arc release from 247 to 275. The
ArcInner control grows from 198 to 212. The 102, 209, 534 and 709
byte sections retain their extents. The 212-byte control supplies
disjoint link inputs and adds no credited interval.

The new build supplies 22 of the 24 compiler inputs. Two longer forms
at 0x1709290 and 0x1714b80 use the unchanged HFT2 objects of the
[earlier same-extent census](../RE-002-i3929-harness-same-extent-census/).
They come from the [Hyper TLS harness](../RE-002-i3929-hyper-fork-tls-tracing-log-census/).
The checker pins the old compiler pool and descriptor file, verifies both
raw hashes, and confirms each field's kind, width, addend and position
against the corresponding fresh helper. Fields after the additional
load shift by three bytes. These two sections are reused compiler
outputs. The current small build does not emit those longer variants.

## Link inputs and limits

Zero all 24 FDEs in an authenticated ELF copy. The code reader refuses
any held-out function. Resolve all inputs and apply S + A - P before
reading native bytes or the 24 earlier registered sources for comparison.

* The separate 212-byte ArcInner, 534-byte poll and 709-byte receiver
  match the fresh compiler sections outside fields. Their common GOT
  and PLT roles supply allocator, Arc, panic, mutex, syscall, yield and
  unwind references. An independent sender clone at 0x15e8cd0 gives
  the channel release GOT slot. Its dynamic relocation reaches
  0x15c2db0. The earlier release comparison had all but field +72.
* Five disjoint receiver cleanups call the queue pop helper two or
  three times apiece. Each supplies the same task Arc slot through at
  least two references. The slots point to 107-byte helpers. Distinct
  slots in the last two groups also resolve the nearby queue drops.
  The two 135-byte functions each have a separate uniquely closest
  receiver less than 4 KiB away.
* Queue diagnostics and panic Location records occur in five groups.
  Pair them by occurrence order. Each receiver's independently observed
  mpsc/mod.rs 985:29 reference selects its group. Check agreement with
  the order of all five independently recovered queue pop addresses.
  Additional references at 0x15b64b0, 0x1714e50 and 0x2b938c0 test
  this association directly. Disjoint mutex and poison cleanups and
  a matching poison vtable supply the local receiver helpers.
* Three groups of Map and StreamFuture diagnostics use the same
  occurrence-order inference. 0x16d69d0 selects the local message
  and Location. The two direct callee assignments use the longer
  HFT2 helpers at their established addresses. Both helpers must
  reproduce their entire FDEs independently.
* For the eleven 102-byte disconnect cleanups the receiver anchors
  are direct calls from 0x146c260, 0x16a3b00 and 0x2a9bcc0. They
  lead to 0x15e80d0, 0x1714b80 and 0x2a0f5f0 respectively. Assign
  the uniquely closest of these three destinations to each wrapper.
  This predicts five, five and one calls. It is a retrospective
  layout inference. Excluding those wrappers leaves 13 complete FDEs
  with 4,566/4,566 equal bytes.

These single-image checks use disjoint code at the other
[disconnect addresses](../RE-002-node115-futures-disconnect/) as
witnesses, including the capture's differently scheduled Map peer.
The two packets have disjoint measured ranges, but their witness sets
overlap. They do not establish a simultaneous independent link of
every dependency. The original concrete channel payloads, original
module order, LSDA and whole-node image remain open. Additional
233-byte senders have multiple candidate Arc slots and are excluded.

## Offline replay

Prepare the [P01 locked build](../RE-002-node115-tokio-spawn-cse/#offline-replay)
through its Cargo build, preserving signal-hook-registry 1.4.8.
Set `dir` to that root. Use the cached crates in the disconnect lock,
Rust 1.95.0, Python 3.14 and pyelftools 0.33. From the repository root

```sh
set -eu
here=research/work-items/RE-002-node115-futures-channel-family
(cd "$here" && sha256sum -c MANIFEST.sha256)
python3 -B "$here/rebuild.py" "$dir"
```

[Offline log](offline.log) records two fresh builds. The checker
rejects single-bit changes at every literal and placed byte, removal
of each compiler field and an eight-byte shift of each target.
