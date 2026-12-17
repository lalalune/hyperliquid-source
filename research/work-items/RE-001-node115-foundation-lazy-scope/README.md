# RE-001 | Tracking a lazy operation through normal return and unwind

Linux node #115 x86-64, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `043140db1f03cf49f10d462436a5f385ad28abb3` with local work.
Static ELF inspection and offline Rust builds.

## Operation lifetime

The [lazy admissions](../RE-001-node115-foundation-lazy-admission)
pass true for worker allowance to `0x154c2c0` and `0x154c4e0`.
Each scope reads the detection byte at +32. A zero value bypasses
tracking and still calls its operation. With tracking enabled the
log case acquires through `0x15d40f0` and the critical-message case
through `0x15d46d0`. Both then skip the Rayon check for these callers.
Normal tracked completion releases the guard through `0x156f3b0`.
The return zero at +423 is shared by both paths.

The [comparison](verify.py) binds both transfers per scope to the
same operation and checks both copies of the release and input cleanup
calls. Each 52-byte exception table is identical to the corresponding
target table. An acquisition failure goes to +443 and releases the
input. The diagnostic branch has a separate snapshot cleanup at +462.
The operation call at +398 unwinds to +497, which releases the guard
without disposing of an already transferred input. The untracked call
at +418 has no local cleanup. The two tables start at `0x179960`
and `0x179994`.

## Rebuild

The earlier one-unit builds in the admission packet inlined more code.
Their 16-unit build had 550-byte tracking bodies with a tail transfer
on the bypass path. The [build](build.sh) now specializes a copy of
[LockId tracking](../../../src/node115-base/src/lock_id.rs) to a unit
operation with a zero status returned after either call. It drops the
violation vector at the TLS boundary and keeps the tracking method
out of line. The [normal return evidence](../RE-001-node115-zero-result-wrappers)
motivates that specialization. The admission driver supplies the
owned captures. Both application operations remain opaque. Their
five-byte local jumps differ from 2,184 and 1,211 target bytes.

Two 537-byte tracking FDEs agree, with 886 raw bytes equal and
868 of 868 equal outside relocation and relaxation fields. The
two worker TLS instructions use the existing GOT-to-local-exec
rule, checking the rewrite and -0x488 displacement separately.
Each body has 25 operand bindings. The [records](records.json)
also preserve 15 rechecked helpers. Two distinct snapshot symbols
produce identical object bytes and relocation lists for `0x15d3300`.
Only the two tracking scopes receive credit. See [raw bytes](rebuilt.hex)
and [offline output](validation.txt).

## Replay

Use the [lock scope](../RE-001-node115-foundation-lock-scopes) instructions
to prepare two dependency trees and run from the root.

```bash
p=research/work-items/RE-001-node115-foundation-lazy-scope
for i in a b; do
    w=work/lock-scopes-$i
    bash "$p/build.sh" "$w/scope" "$w/rate/release/deps" "$w/rayon/release/deps"
    python3 -B "$p/verify.py" "$w/scope"
done
```

The [tests](checks.rs) exercise tracked and bypass calls, zero status,
worker allowance and exactly-once disposal across two panic paths.
No captured node execution, payload equivalence or component-wide
identity is claimed.
