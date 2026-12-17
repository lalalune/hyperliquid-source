# RE-006 #3915 · Can Book supply both priority clocks?

Orderbook, Linux x86-64 #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source inspected at `45310432840065fa6a51d9d9dded1b5e721b1bd6`.
The separately reviewed `f36d267dcfe083bf3c9516d13dcf35b60926217c`
takes explicit epoch milliseconds and a window in seconds. The two
call sites alone left the origins of those inputs open.

## Observations in offline.log

ELF VAs, stack offsets relative to each caller's post-prologue RSP.
The context name below describes a register value local to each call.

* Insertion saves R9 at +0x28 (0x23ebef7). The reload at 0x23ecd7a
  gives the base for +0x60, saved by address at +0x108. At 0x23ee127
  the caller snapshots 8+4 bytes into +0x130. A second reload at
  0x23ee239 takes context+0xa58 into +0x20. At 0x23ee8fd RSI points
  to that snapshot and XMM0 holds the saved window. The priority tag
  test at 0x23ee90e follows expiry even for the ordinary append.
* The priority branch copies the **same snapshot** at 0x23eea73
  into +0x420, 16 bytes into the +0x410 record. The call at 0x23eeaba
  passes level+0x30. At 0x24c43f2 the index scales by 32 and the
  second vector lands at entry+0x10. The reader at 0x23fec3f loads
  three words there. In contrast, slab input +0xb8 at +0x988 came
  from +0x848 at 0x23ee0b9, within the earlier +0x7b0 copy. Both
  0x110-byte copies use +0x8d0. Cursor expiry reads a single qword
  at slot+0xb8 (0x23ff0e5). These are separate paths. Equality of
  their projected values has not been established.
* Cancellation saves RCX at +0x30 and RDI at +8. Both the tree hit
  (0x23cf621 via 0x23cf917) and the 136-byte stride hit (0x23cf8b2)
  reach 0x23cf921. RCX reloaded from +0x30 supplies +0x60/+0x68
  to +0x220 and +0xa58 to XMM0. The call at 0x23cf954 precedes
  the vacant tag write at 0x23cf9ed and conditional cursor/key
  cleanup at 0x23cfb47/0x23cfb9a. A missing level can bypass expiry
  (0x23cf5bf to 0x23cf977). This is a conditional operation.

## Interpretation and blocker

For positive years the ring arithmetic at 0x23fec71..0x23fed26
uses year = word0 >> 13, ordinal = (word0 >> 4) & 511. With y =
year - 1, days = floor(1461y/4) - floor(y/100) + floor(y/400)
+ ordinal - 719163. The second word adds seconds after scaling days
by 86400. The third contributes floor(nanoseconds / 1000000) via
multiply by 0x431bde83 and shift by 50. The signed result clamps
at zero before adding the window. The same fraction and clamp
occur for now at 0x23feb10/0x23feb92 and 0x23ff1ba/0x23ff1cd.

The static projection agrees with datetime at 146097/146097 day ends
and clamps the last millisecond before epoch. For a 1000 ms start
and 1 ms delay, 999999 ns into second one is too early and 1000000 ns
is due. A zero window fails the first case. Reusing start as now fails
the second. These are synthetic controls for the unsigned below
branches at 0x23fed46 and 0x23ff227.

before.log shows matching.rs copies req.timestamp to the order.
Book has no window or priority index, insertion has no priority input,
and cancellation has no current time. The oracle and sink expose
risk and overflow operations only. No exact connection follows from
these inputs. Keep matching.rs unchanged. Next trace initialization
of context+0xa58 and the producer of the slab timestamp alongside
context+0x60. Context ownership, nonpositive years, helper closure
and other callers remain open. No target execution, Rust change,
byte-equivalence claim or gate change.

## Offline replay from repository root

After make doctor verify and make index fde-index, run the following
with Python 3.12.3 and GNU binutils 2.42. FDEs bound disassembly only.
Selected instructions retain bytes without masking. Display symbol
suffixes and trailing whitespace are omitted. The negative control
changes only the expected displacement in a disposable checker.

```bash
d=research/work-items/RE-006-node115-priority-level-and-books/caller-times
set -e
echo "RE-006 #3915"
git rev-parse HEAD
sha256sum artifacts/node/115/hl-node src/node115-orderbook/src/matching.rs
grep 'Valid signature: artifacts/node/115/' ~/doctor.log
readelf -rW artifacts/node/115/hl-node | grep '00000000064df508 '
sed -n '133,143p;222,235p;452,457p;654p;713,718p' src/node115-orderbook/src/matching.rs
python3 -V
sed 's/rcx+0xa58/rcx+0xa50/' "$d/check.py" > work/wrong-window.py
if python3 work/wrong-window.py >work/bad.log 2>work/bad.err; then exit 1; else echo "wrong window exit=$?"; tail -3 work/bad.err; fi
python3 "$d/check.py" > work/times.log
cmp "$d/offline.log" work/times.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
```
