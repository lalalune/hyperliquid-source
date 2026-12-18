# RE-002 #11388 #3929 · Hyper HttpConnector caller at 0x17457f0

Foundation / vendored-crates. Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 09bd20431c. Can the late formatting [probe](../RE-002-hyper-remote-poll)
recover the cleanup comparison at +10412/+10414 while keeping its remote
poll, selector and socket setup in one build?

## Observations

[caller.py](caller.py) reads the actual ELF FDE at 0x17457f0..0x17480df,
the complete object STT_FUNC, CFI, LSDA, dispatch tables and callee edges.
The three-unit builds give identical caller code. There are 9,515/10,479
raw equal bytes and 9,428/9,428 equal outside relocation fields and one
TLS relaxation. The branch starting at +10406 now has the exact bytes
`80bb23010000010f85` (compare the byte at rbx+0x123 with 1, jump on
inequality). Both builds fail on shifting the target one byte, changing
its first bit, corrupting the TLS register or omitting the first field.

* There are 63 PC32, 61 PLT32 and 137 GOTPCREL fields of four bytes
  each. GOTTPOFF at +6474 identifies Tokio CONTEXT in the object. The
  repository comparator checks the initial-exec to local-exec relaxation
  at +6471, `4c8b2d00000000` to `49c7c5d0eeffff`, retaining r13.
  No other masks. CFI agrees after stripping trailing zero padding.
  All 656 LSDA bytes agree from the target LSDA pointer.
* The 32-byte vtable at 0x640e908 has two RELATIVE entries. Offset 24
  selects 0x17457f0, offset zero selects 0x174d9c0. The probe has
  corresponding absolute relocations for the call future and drop glue.
  Both layouts give size 3744 and alignment 8. The destructor has
  217/257 raw and 209/209 fixed bytes equal. No destructor credit.
* Ten table references select eight bases at 0x480414 plus
  0/16/36/64/80/100/120/136. All 38 signed displacements agree with
  object relocations and point to instruction boundaries. The URI
  formatter at 0x1745eb3 and selector call at 0x1745f38 agree with the
  [URI analysis](../RE-001-i11388-r6w19-hyper-override-uri).
  Calls at 0x17461de, 0x17463ae, 0x17463d9 and 0x1746592 reach 0x16f6f90.
  Slot 0x64e14a8 resolves socket setup at 0x2e7db50.
* Of 25 destinations with one local definition in the retained root
  and Hyper objects, 22 qualify in the setter build. These include
  the 3,878-byte remote poll and both [fork functions](../RE-002-hyper-override-socket)
  at 0x2e7c100 and 0x2e7db50. Remaining object vs target lengths
  are 738 vs 752 at 0x1724020, 88 vs 100 at 0x2e8d9a0 and 673 vs
  533 at 0x174ccc0. The DNS build qualifies 20 of 25. It recovers
  0x174ccc0 but loses 0x16f6f90 (4634), 0x16f5e80 and 0x16fbe00.

## Compiler controls and interpretation

The Hyper 0.14.16 fork source matches the late variant byte for byte.
It formats the URI after resolution, declares addresses before the URL
and suppresses the line 573 debug event. The [existing probe](../RE-002-hyper-remote-poll/main.rs)
alone leaves two fixed differences at the cleanup branch. Each new
build retains one additional entry point through black_box.

| Additional root | Root CGUs | Caller size | Result |
| --- | ---: | ---: | --- |
| [Set override map](set.rs) | 3 | 10479 | All fixed bytes equal |
| [Box a Tokio lookup](dns.rs) | 3 | 10479 | Same caller body, different helpers |
| Set override map | 4 | 10267 | Extent rejected |
| Box a Tokio lookup | 4 | 10280 | Extent rejected |

The two-byte disagreement can arise from compilation context alone.
These results support the late formatting fork model. They leave the
actual root set, original CGU count, exact fork commit and dependency
graph unresolved. Registration covers the caller once. Other referenced
bodies, aliases, recursive calls, complete data, TLS identity, CIE,
LSDA boundary and final link remain open. No gate change.

## Reproduction

Use fresh work/i27setroot and work/i27dnsroot directories, locked cached
crates and the pinned [probe profile](../RE-002-hyper-remote-poll/probe.toml).
[build.sh](build.sh) uses rustc 1.95.0 ThinLTO and two Cargo target
directories with reusable dependency caches. The script compiles only.
[records.json](records.json) and [bodies.bin](bodies.bin) retain both
controls and both positives. [offline.log](offline.log) includes versions.
Replay checks the stored bodies without requiring the compiler outputs.

```sh
r=research/work-items/RE-002-hyper-dns-caller
(cd "$r" && sha256sum -c MANIFEST.sha256)
python3 "$r/caller.py" --replay
bash "$r/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, capstone, elftools;print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum -c "$r/inputs.sha256"
python3 "$r/caller.py"
python3 "$r/register.py"
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

To regenerate, run caller.py --write, register.py --apply and make catalogue.
