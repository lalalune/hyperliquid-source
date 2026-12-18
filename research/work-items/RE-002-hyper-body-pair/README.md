# RE-002 #11388 #3929 · Distinct Hyper BodyWrite instances at 0x1741830 and 0x2cc9fe0

Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Foundation / vendored-crates, base 6fbce5931b.
The [first constructor](../RE-002-hyper-body-write) matched both target
bodies outside relocations. That probe had only one matching definition.
Does a single independent build retain two distinct constructors and
both incoming h2 send_eos_frame calls, with the observed sharing of
vtable methods?

## Static comparisons

[pair.py](pair.py) checks object STT_FUNC extents, actual probe ELF
symbols and dispatch operands, and node .text FDEs. All addresses below
are ELF VAs. Calls are E8 at caller +89, with the relocation at +90.
Four root CGUs yield the following one-to-one pairing in both builds.

| Edge or data | Node first | Probe first | Node second | Probe second |
| --- | --- | --- | --- | --- |
| send_eos_frame | 0x17090f0 | 0x125620 | 0x2b91650 | 0x1a81f0 |
| Error::new_body_write | 0x1741830 | 0x196c00 | 0x2cc9fe0 | 0x1f16f0 |
| h2 error table | 0x640e738 | 0x300cf8 | 0x644e8e8 | 0x304150 |
| Nested table | 0x640e718 | 0x300cd8 | 0x644e8c8 | 0x304130 |
| h2 drop | 0x1740d30 | 0x190f20 | 0x2c94ec0 | 0x1ec8a0 |
| Hyper drop | 0x1740f20 | 0x191050 | 0x2c95c80 | 0x1ec900 |
| Debug | 0x17416d0 | 0x195270 | 0x2cc9960 | 0x1f03b0 |
| Display | 0x179c1e0 | 0x122ea0 | 0x179c1e0 | 0x122ea0 |

* The 406-byte callers give 357 and 355 raw equal bytes and 354/354
  fixed bytes each. Their object references resolve to different symbols
  ending in `0bcc2f7c752c02d2E` and `7422e85873920a07E`. The linked
  probe contains two distinct caller addresses and two distinct callee
  addresses. The E8 displacements in that ELF select the respective
  constructors.
* The target intervals are 0x1741830..0x17419bc and 0x2cc9fe0..0x2cca16c.
  Both constructors give 336/396 raw equal and 336/336 fixed. Only
  the 15 four-byte PC32, PLT32 and GOTPCREL fields per object are
  masked. Each independent symbol has the same unrelocated body hash.
  CFI agrees after stripping zero padding. All 52 LSDA bytes agree
  at each FDE's LSDA pointer. Omitting the first field, shifting the
  target by one or flipping its low bit fails.
* The two PC32 fields at +212 and +324 select the same 88-byte table
  per function. All nine absolute object relocations have counterparts.
  The nested 32-byte Display table at slot +40 references the same
  destructor and Display function as the containing table. All eight
  function slots qualify by complete object bodies, including the
  177-byte Debug methods and shared 566-byte Display. Drops at +343
  and +378 match slot zero. At +353 both 179-byte Hyper drops qualify.
  The records retain every tested helper's source and target hashes,
  extents and relocation fields.
* Nine CGUs retain both calls but one constructor shrinks to 230
  bytes. The other still qualifies. The [original Wave 2 candidate](../RE-002-i3929-harness-same-extent-wave2)
  at 0x2cc9fe0 differs at +49 alone, storing tag 9 instead of 12.
  Its digest equals the previous no-server control.

## Interpretation and limits

The [library](lib.rs) retains a TLS client. The [binary](main.rs)
retains a plain HTTP client and the library entry. The source pairing
uses library then binary. Both orders are compatible with the fixed
bytes, so this does not establish which target caller used TLS.
The independent symbols and linked edges support two physical instances
of the same operation. The only registry change is replacement of
the existing 0x2cc9fe0 candidate through the registry helper, retaining
the negative under prior_candidate. No new interval, second logical
operation, helper credit or gate change. Remaining gaps include original
crate boundaries, exact fork revision, full transitive call and data
identity, CIE, LSDA ends and final link.

## Reproduction

From the repo root with cached locked dependencies and a fresh
work/i27paired. [build.sh](build.sh) uses the [pinned profile](../RE-002-hyper-remote-poll/probe.toml)
with a renamed harness, Hyper 0.14.16, h2 0.3.26, hyper-tls 0.5.0,
hyper/stream, the late formatting override fork and ThinLTO. Two
Cargo target directories reuse dependency caches. No executable runs
from the node or the probe. [offline.log](offline.log) includes versions.
[records.json](records.json) and [bodies.bin](bodies.bin) support
constructor replay without the build tree.

```sh
s=research/work-items/RE-002-hyper-body-pair
(cd "$s" && sha256sum -c MANIFEST.sha256)
python3 "$s/pair.py" --replay
bash "$s/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, capstone, elftools;print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum -c "$s/inputs.sha256"
python3 "$s/pair.py"
python3 "$s/register.py"
python3 -m unittest tests.test_audit_i3929_harness_same_extent_wave2_115
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regeneration uses pair.py --write, register.py --apply and make catalogue.
