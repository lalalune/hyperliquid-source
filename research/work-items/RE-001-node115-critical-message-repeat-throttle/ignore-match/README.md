# RE-001 #3906 | Which critical messages trigger a short retry?

Foundation, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `50f8093e48501c696f516c430262371d02aefccb`. The [downstream](../downstream/)
log from db41161783c391a0e19797c050d38e710dcac167 reproduced unchanged on
main (7f6974716088644925f5af5e01d2f91e7878d223). It leaves the nested
predicate open. All addresses below are linked ELF VAs.

## Inputs observed at 0x1509f76

Slot 0x64e0af8 resolves to 0x1507f10. Two independent data paths meet here.

* RDI/RSI load state +0x50/+0x58. The [first tracker](../../RE-015-alert-tracker-init-115/)
  starts at +0x30. Its initializer uses descriptor 0x63fbf80 (15 bytes,
  `crit_msg_ignore`) at 0x154a3b7. On reader success the second and third
  words from 0x15039e0 pass through local +0x40/+0x48 then +0x68/+0x70
  to tracker +0x20/+0x28 at 0x154a6c4 and 0x154a6cd. Error fallback writes 8/0.
  The owner copies both together via XMM2 at 0x150c079 and 0x150c08b. This selects
  the ignore vector, distinct from the acknowledgement tracker at +0x90.
* RDX retains the time sample. RCX/R8 carry pointer and length of the
  **second** formatted buffer, saved before the optional +0x78 diagnostic.
  In [the handler](../handler.gnu.txt) the first template at 0x4399ba takes
  an empty slice (1,0), state string (+8/+0x10 via 0x14fcb40) and the
  incoming RDX/RCX formatting pair saved at stack +0x198. The second
  template at 0x431560 takes (1,1) through 0x1688780, the
  [timestamp](../../RE-012-node115-critical-message-time-argument/) and the
  first result. The odd length tag shifts to zero at 0x168068b. Thus the
  searched text is `{timestamp} label={state label}: {rendered message}`.
  Even a fragment confined to the prefix can satisfy a rule.

## Matching and retry

The control flow implies **any unexpired rule with all its fragments present**.
The [strict time check](../../RE-012-node115-diagnostic-time-order/) excludes
equality. Outer exhaustion returns zero. At 0x1508020 the inner cursor advances
24 bytes. A false low bit skips to the next 40-byte rule before the inner end
test. Reaching the end returns one, including a rule with no fragments.

Each fragment uses +8/+0x10 as pointer/byte length. An empty one passes.
A longer one fails. Equal nonzero lengths use bcmp at 0x15080a2. Shorter
patterns include a single-byte scan (0x1508070) and sliding bcmp (0x15081fc,
including the final possible start via JBE). Each restarts from the same text,
so order and multiplicity need no distinct occurrences. Six calls target the
[source-matched SIMD substring helper](../../RE-002-node115-simd-substring-source/)
at 0x150cd90. The separate 0x1508227 search path compares bytes in both
directions (0x15083bb, 0x1508407, 0x15084c2 and 0x1508509). Its skip arithmetic and
all vector tails have not been independently proved for every input.

A short **gate failure** returns via 0x154cfb6 and 0x150a083 without writing
the sample or invoking the matcher. The prior deadline stands. On short
**success followed by a match**, saved AL at +0xe reaches DL and forces
0x150a399. The downstream clear at end−0x18 is exactly short base
(end−0x20) +8. On the next same-record short check, provided the long gate
again fails, 0x154ce59 skips deadline arithmetic and 0x154cfbe writes all
12 sample bytes and returns one, even for an unchanged sample. A further
match can repeat this cycle. With no match the successful sample remains.

## Offline reproduction

From repository root after `make index fde-index`, Python 3.12.3, Capstone
4.0.2 Intel syntax, GNU readelf 2.42. First block reproduces before.log at the baseline.

```sh
p=research/work-items/RE-001-node115-critical-message-repeat-throttle
python3 "$p/downstream/verify.py" > work/w8downstream
cmp work/w8downstream "$p/downstream/after.log"
git rev-parse HEAD
sha256sum artifacts/node/115/hl-node
grep -A2 'nested matching rules' "$p/downstream/README.md"
sha256sum work/w8downstream "$p/downstream/after.log"
grep -E '^0x(1507f10|1509b70|150c020|150cd90|154a360|154ce40|1544990|1680500|1688780)' work/index/node-115-fde.tsv
python3 --version
readelf --version | head -1
```

```sh
d="$p/ignore-match"
python3 "$d/verify.py" > work/8check
cmp work/8check "$d/after.log"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Seven unwind ranges decoded fully, selected operands and edges checked.
All 18 single-bit edits to private instruction copies rejected by local
checks after digest validation. No masks, execution, Rust comparison or gate
claim. Next trace how tracker refresh replaces the rule vector.
