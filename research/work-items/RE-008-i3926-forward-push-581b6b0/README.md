# RE-008 #3926 · Queue push from the consensus forwarding worker

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Source baseline b3cb0dcbab. Does the same Rust worker account for the
queue element stride, growth path and cleanup called by its local send?

## Evidence

All addresses are ELF VAs. The RELATIVE at 0x64b8f38 binds the poll
at 0x5a7dce0 to the vtable whose destructor is 0x5a3ad30. The poll
references node/src/consensus/server.rs 200:34, pops through 0x5819960
and calls 0x581b6b0 at 0x5a7e0b3. A closed send reaches 0x5a4c620
at 0x5a7e112. The verifier selects the compiled push by following the
constructor vtable and the poll's call relocation. The poll itself
still differs, at 1,663 versus 1,655 bytes for the baseline probe.

The complete .text FDE [0x581b6b0,0x581b8b5) reserves one index by
locked xadd at +0x11. The low five bits select one of 32 positions.
At 0x581b830 the index is scaled by 64. Four 16-byte loads and stores
precede a locked OR at block offset 0x810. The allocation is 0x820
bytes. Block index and next pointer sit at 0x800 and 0x808. On growth
the comparison against 0xffffffffffffffdf precedes adding 32. Above
that boundary the overflow panic uses 0x64b68e0. The checker compares
the path suffix /src/sync/mpsc/block.rs and line 361 column 36 in the
linked probe and target. The full path lengths differ (42 and 66).

The landing pad at 0x581b89b calls 0x57e1ec0, distinct from the closed
send drop. The LSDA covers both allocation failure and index overflow.
The 188-byte cleanup calls the vector drop at 0x5b4db60 and a message
drop at 0x57e22a0. The checker follows the actual linked cleanup symbol
from the push, including its message call. No twin earns extra credit.

## Implementation and comparison

The existing MIT RE-008-i3926-forward-drop-5a3ad30 probe instantiates
vendored Tokio 1.53.1 list::Tx::push on the batch-20 Task. Its 64-byte
stride and drop paths fit the forwarding worker. This is dependency
code shared with other callers. No exclusive ownership is inferred.

Automatic inlining already gives the 517-byte push but a 556-byte
cleanup. Marking the Message destructor noinline in LLVM preserves
every raw push byte and reproduces the called cleanup. The flag is
a probe setting. Widening Task::Tick from six to ten words with the
same flag changes push to 533 bytes. See offline.log for the hashes,
differences, destinations, CIE, CFA and LSDA checks.

| ELF VA | Bytes | Raw equal | Equal outside RELA | Placed |
| --- | ---: | ---: | ---: | ---: |
| 0x581b6b0 | 517 | 495 | 489/489 | 517 |
| 0x57e1ec0 | 188 | 171 | 164/164 | 188 |

Only the first row adds coverage, under vendored-crates. Four GOTPCREL,
one PC32 and two PLT32 fields have width four and addend -4. Each is
checked against its expected symbol role and target destination.
No other bytes are masked. Both functions reject a one-bit mutation
at every byte through code or destination checks and reject both
one-byte extent changes. Object and linked unwind records agree with
the target including call-site ranges, actions and personality.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, GNU ld 2.42
and rustc 1.95.0 (59807616e, LLVM 22.1.2), use fresh directories.
The build checks the net-utils lockfile, uses offline dependencies,
overflow checks, opt-level 3, four worker codegen units and ThinLTO
with threshold 225. Linking permits unresolved allocator symbols.
No generated executable or captured code is run.

```sh
set -e
p=research/work-items/RE-008-i3926-forward-push-581b6b0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/forward-push-$n
    bash "$p/build.sh" "$out"
    python3 -B "$p/census.py" "$out" > "$out/result.log"
    cmp "$p/offline.log" "$out/result.log"
done
objdump -d -Mintel --start-address=0x581b6b0 --stop-address=0x581b8b5 artifacts/node/115/hl-node
```

## Results and limitations

Both builds reproduced the log. The model leaves encoding and publishing
opaque. The exact Task type, deeper helper bodies, absolute data layout,
poll equivalence and whole-component identity remain open. No gate change.
Next compare the two poll landing pads for message destruction and publishing.
