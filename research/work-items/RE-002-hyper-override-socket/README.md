# RE-002 #11388 #3929 · Hyper connector field order and socket setup

Foundation / vendored-crates on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base a1572eadc2 plus the [TLS caller probe](../RE-002-tls-override-call).
Can one build of Hyper 0.14.16 explain the override selector, all four
calls to the remote constructor, its cleanup and the socket setup?

## Observations

[measure.py](measure.py) checks exclusive ELF VA ranges against the actual
FDEs and the complete STT_FUNC sections. The addresses build gives

| Function in client/connect/http.rs | Range | Raw equal | Outside RELA | Fields | LSDA bytes |
| --- | --- | ---: | ---: | ---: | ---: |
| ConnectingTcp::new | 0x2e7c100..0x2e7d609 | 5208/5385 | 5193/5193 | 48 | 104 |
| ConnectingTcpRemote::new | 0x2e7d9e0..0x2e7db4f | 327/367 | 327/327 | 10 | 16 |
| connect | 0x2e7db50..0x2e7e7ed | 2747/3229 | 2741/2741 | 122 | 212 |

All three qualify only after masking four bytes per PC32, PLT32 or
GOTPCREL field in the object. Total 8,282/8,981 raw and 8,261/8,261
fixed. No placement. CFI instructions agree after trailing zero padding
and LSDA bytes agree for the object section lengths. A shifted target,
a flipped first bit and omission of the first relocation fail on each.

* The poll at 0x17457f0 calls the selector at 0x1745f38 through
  0x64e1408. The selector references the duplicate URL diagnostic at
  0x44be0e and Location 0x645a110 (494:21). Its three format callbacks
  at 0x2e7ed70, 0x2e97b10 and 0x2e7ec10 all qualify in this build.
  The six references to 0x2e7c000 select a raw-equal 241-byte helper.
* The four E8 calls at 0x2e7cf35, 0x2e7d0a5, 0x2e7d1d4 and
  0x2e7d252 name the remote constructor. Its division diagnostic
  points to 0x645a230 (546:55). This extends the earlier
  [partial comparison](../RE-002-node115-dep-forks-hyper-fork-proof)
  through both cold exits and cleanup.
* At 0x1746bf5 and 0x16f728a two polls call socket setup through
  0x64e14a8. Field +289 reaches socket2 0.4.10 set_tcp_keepalive at
  0x5c68610 (227 bytes, qualified). Dynamic imports agree by name.
  Four warning callsites point to metadata naming the fork at lines
  648, 681, 687 and 693. All four Location columns are 13. The object
  paths lack the target's z_forks/ prefix. We check both path strings,
  line numbers, metadata back pointers and the tracing Value table
  header and method slot. The two io::Error drops at 0x2e7bdd0 and
  0x2e854e0 qualify separately at 206 and 209 bytes.

## Compiler controls and inference

The [P01 patch](../RE-002-i3929-p01-hyper-fork-client/harness/hyper-fork.patch)
supplies the override model. In that order, selector and socket already
qualify. The constructor has 24 fixed differences at +212..+235. It
copies the optional address before storing the timeout. The target
stores the timeout first. Changing only the declaration order yields
the following comparisons. The initializer and argument order stay fixed.

| Variant | Fields in declaration order | Selector / remote / socket lengths | Remote cleanup at 0x2e7bfc0 |
| --- | --- | --- | --- |
| override | URL, override, list, timeout | 5385 / 367 / 3229 | outside this control |
| ordered | URL, list, timeout, override | 5385 / 367 / 3229 | fails 30 fixed bytes |
| addresses | list, URL, timeout, override | 5385 / 367 / 3229 | qualifies |
| adjacent | list, timeout, URL, override | 5385 / 367 / 3229 | qualifies |

The last three produce identical [object bodies](ordered.bin) for the
three roots. The 52-byte cleanup distinguishes them. Its first size
load uses +0x58 and its first allocation pointer uses +0x48. It releases
the list before the URL at +0/+8. The ordered variant reverses those
operations. This supports a partial order within this model. Even
agreement of all ten checked helper bodies leaves two viable declarations.

[Stock](stock.bin) gives 1443 / 294 / 3223. Substituting Arc<str> for
String in P01 gives [5207 / 380 / 3229](shared.bin), retaining the
socket match. Adding tracing/release_max_level_error to P01 reduces
socket setup to [1585 bytes](quiet.bin) and preserves the original
constructor miss. These controls constrain code generation without
identifying a unique Cargo feature graph or the exact private commit.

## Reproduce

From the repository root with GNU tools, cached locked crates and fresh
work/i27socket-* directories. [build.sh](build.sh) uses the pinned MIT
probe and public Hyper source with its original license. Release ThinLTO,
overflow checks, opt-level 3, four root CGUs, hyper/stream, tracing 0.1.41
with log, log 0.4.35 with max_level_off, tokio 1.53.1 full and jemalloc.
Two Cargo target directories can reuse unrelated dependency caches.
No node, visor or probe execution. [offline.log](offline.log) records
versions and results. [records.json](records.json) retains both passes'
common output, all object fields and full negative extents.

```sh
p=research/work-items/RE-002-hyper-override-socket
bash "$p/build.sh"
rustc +1.95.0 -Vv
cargo +1.95.0 -V
python3 -c 'import sys, capstone, elftools;print(sys.version.split()[0], capstone.__version__, elftools.__version__)'
sha256sum -c "$p/inputs.sha256"
python3 "$p/measure.py"
python3 "$p/register.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
make verify catalogue-check
```

Regeneration uses measure.py --write, register.py --apply and make catalogue.
Only 0x2e7d9e0 is new. During integration cf623259b1 landed the selector
and socket setup through [another probe](../RE-002-i3929-elf-http-read).
Registration verifies those two body hashes and keeps their entries.
No helper, twin or gate credit. Full poll contexts, recursive helpers, remaining GOT identities,
complete vtables, CIE and LSDA boundaries, final link and fork provenance
remain open. Next check the timeout and error cleanup in 0x16f6f90 with
the address list declared first.
