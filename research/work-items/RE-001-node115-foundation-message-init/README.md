# RE-001 | Log initialization and cleanup of two critical-message trackers

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local work.
Static ELF inspection and offline Rust comparisons.

## Two lazy states

The [admission evidence](../RE-001-node115-foundation-lazy-admission)
identifies the initializer pointers at `0x64efd00` and `0x64efeb8`.
At `0x1544b5d`, the log operation checks for signed minimum plus two,
calls through the first pointer if needed and copies 232 bytes.
The complete initializer at `0x150c1e0` writes signed minimum plus
one at +0 and +96, a zero word at +80 and a false byte at +88. The
second group is copied as 136 bytes at `0x1544e19`. Two absent
groups in the [Rust probe](driver.rs) reproduce all 33 bytes verbatim.
The field types inside the absent groups are provisional.

The critical-message initializer calls two routines at
`base/src/crit_msg.rs` lines 766 and 767, column 13. Their file
name references select `crit_msg_ignore` and `bug_alert_ack` for
the `/file_mod_time_tracker/` format. The two 96-byte results occupy
+48 and +144 of the [408-byte state](../RE-001-node115-foundation-critical-operation).
Both routines set binary64 5 at +48 of their result, clear +56 and
+72, then copy 12 timestamp bytes to +80. The loader probes do not
implement either 1,341-byte routine.

The parent exception table at `0x17623c` routes failure of the second
load to +421, dropping the first tracker. Failure in the later string
allocation path routes to +392 and drops the second before the first.
The [verifier](verify.py) checks all six regions and both cleanup
paths. A mistaken early drop would touch uninitialized storage.

## Rebuilt drops

Both objects release a path, then a vector of 40-byte records, then
an optional owner at +72 through an indirect function. At `0x150c320`
each record releases a single string-like allocation. At `0x150c3c0`
it first releases a vector of 24-byte elements and their allocations.
String and Vec of String reproduce the drop behavior. The remaining
16 bytes per row are opaque. The optional error probe checks ownership
and the dispatch pattern. The original error type remains uncertain.

One codegen unit produced 288 bytes for the nested drop. With 16 and
ThinLTO both complete drops match, totaling 422 bytes with six checked
sized-deallocator operands. Both count as core drop glue. The
critical-message parent differs in store order and unwind code at
432 versus 446 bytes and stays excluded. No whole-state, file-reading
or node-execution claim is made. See [records](records.json),
[object bytes](rebuilt.hex) and [offline tests](validation.txt).

## Replay

Prepare the dependency trees as in the
[critical counts packet](../RE-001-node115-foundation-critical-counts).
Run from the repository root.

```bash
p=research/work-items/RE-001-node115-foundation-message-init
for i in a b; do
    w="$PWD/work/critical-$i"
    bash "$p/build.sh" "$w/init" "$w/rate/release/deps" "$w/maps/release/deps"
    python3 -B "$p/verify.py" "$w/init"
done
```
