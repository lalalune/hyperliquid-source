# RE-012 #3911 | Does local exhaustion undo an IP sweep?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source base `b0c0bbdb2ad2fb7751fad29be3b4577db0548d0a`.
The changes select the UTC import for unit tests in
`src/net-utils/src/ip_semaphore.rs` and exercise the registry in
`src/net-utils/src/ip_semaphore/tests.rs`. Production retains the same
UTC function, registry body, guard and permit backends.

## Observations

[target.txt](target.txt) uses ELF virtual addresses. At 0x477116a the
constructor loads 60.0 and at 0x4771179 it clears the date. Under the
registry lock, 0x4784a99 obtains one UTC sample through 0x64e0990.
The call through 0x64e0008 at 0x4784aa8 passes that sample and the
gate at registry +0x30 to 0x154ce40. With date and seconds equal,
0x154cfb2 compares deadline nanoseconds with the current word. Unsigned
below at 0x154cfb4 takes the 12-byte update at 0x154cfbe. Equality
returns false without a store.

On true, 0x4784abd calls 0x476c260 before lookup at 0x4784ae0. The
small-map path calls 0x476aea0 and compares the permit word shifted
right by one with the limit at 0x476af05, as in the
[parent packet](../README.md). For an open local word of zero,
0x4784b18 takes the edge to 0x4784b4c, sets error tag 1 and drops the
temporary reference. The nonfinal decrement branches straight to unlock
at 0x4784b6c..0x4784b75. No gate restoration occurs on this path.

## Inference and controls

An exhausted IP can still expire an idle neighbor and commit the next
sweep deadline. With one held permit, denial at exactly 60 s retains the
idle neighbor. Denial one nanosecond later removes it. After release, an
attempt from the neighbor exactly 60 s after that denial must retain the
original IP. The following nanosecond removes it.

The previous test helper advanced a separate timeline, swapped gates and
restored the timeline after the attempt. That concealed any erroneous
rollback within acquisition. The revised helper supplies one thread-local
UTC sample per timed call and verifies consumption. It leaves the real
`FlushGate` in place. Unscripted calls use the normal UTC source.

[offline.txt](offline.txt) contains selected output with build warnings
and process IDs omitted. For the scratch rollback control derive `Clone`
on `FlushGate` in `src/node115-base/src/cadence.rs`, save
`let saved = self.cadence.clone();` before the tick in `Registry::acquire`,
bind its final permit expression as `result`, then return it after
`if result.is_err() { self.cadence = saved; }`. No mutation ships.
Both sets of preexisting tests accepted the mutation, with either helper.
Only the new test failed at the second equality. Removing the mutation
gave 14 default and 17 Tokio passes.

The non-test rebuild reproduced the 825-byte object body of the
[timed-attempt packet](../../RE-012-node115-timed-attempt/README.md).
Its 30 four-byte relocation fields are the only mask. The 705 uncovered
bytes and all 30 bindings agree with #115. This is regression evidence
for an existing window. Concurrent release in a tree sweep, helper
equivalence and whole-ELF identity remain open. No captured code ran.

## Reproduce static excerpts

From the repository root with the index and FDE tables generated, retain
instruction rows without symbol labels or trailing spaces.

```sh
elf=artifacts/node/115/hl-node
sha256sum "$elf"
objdump --version | head -1
readelf --version | head -1
readelf -Wr "$elf" | grep -E '^0+64e(0990|0008) '
grep -E '^0x(476bf70|154ce40|47849c0|476aea0|476c260|476fb90|47710e0)' work/index/node-115-fde.tsv
for range in 4771165:4771184 4784a94:4784b75 154ce4e:154ce88 154cf9b:154cfd1 476c2f7:476c307 476aefb:476af16; do
    objdump -d -Mintel --start-address=0x${range%:*} --stop-address=0x${range#*:} "$elf" | sed -n '/^ [0-9a-f]*:/ { s/ <.*$//; s/ *$//; p; }'
done
```
