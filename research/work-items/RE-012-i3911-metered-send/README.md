# RE-012 #3911 · Where do the three metered send rebuilds diverge?

Transport, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
ELF virtual addresses, exclusive ends. Source base f73892393a. Static only.
This follows the [frame send](../RE-012-i3911-a-frame-send/README.md) into
three other [transport inventory](../RE-012-node115-transport-mapped-inventory/inventory.tsv)
residuals. No new registered windows or gate request.

## Observations

The [records](records.json) check five direct calls by decoding from each
containing FDE and resolving the Location passed in RDX. All paths below
are within node/src/consensus. No exhaustive indirect caller claim.

| Send FDE | Call sites | Source sites | Slot | Ready bits |
|---|---|---|---:|---|
| 0x2ceda40..0x2cedc4d | 0x2af93b6 | server.rs 613:50 | 64 | +0x810 |
| 0x2cedc50..0x2ceddf8 | 0x2af76e6 | execution_state.rs 154:21 | 176 | +0x1610 |
| 0x2cedf60..0x2cee106 | 0x2e0dbfa, 0x2e1b3dd, 0x2e1e913 | mempool.rs 358:32, 338:32, 809:14 | 48 | +0x610 |

Each increments the auxiliary word at the second pointer +16 before
checking the first pointer +448. An even permit value other than -2 can
be increased by two. -2 reaches the abort slot. Odd values select the
rejected-item path. The reservation loop precedes the ticket increment
at +136. The slot index is the low five ticket bits, so 31 addresses the
last slot and 32 starts again at zero in the next block. Publication
precedes the optional indirect wake through method offset 8.

On rejection the three tag tests are respectively equality to 2^63+4,
overflow of a 64-bit negation (2^63), and byte equality to 2. Each such
edge joins the return of 5. Other rejected items pass through their drop
before the counter decrement and return of zero. The tag tests are
consistent with compiler niches. This does not make the reserved values
valid Rust inputs. Names, type identities and atomic memory orders are
inferences. The probe uses the two accessed fields of Sender. It does
not model labels or limits in the full handles.

## Compiled comparisons

[probe.rs](probe.rs) uses Task, PeerView and Stored from the repository's
[batch 17 message layouts](../RE-008-node115-consensus-identity-batch-17/source/messages.rs).
[channel.rs](channel.rs) keeps the live net-utils ownership handoff and
binds the rejected error until the end of the match arm, before rollback.
With three codegen units and inline threshold 275, LLVM MemorySSA walk
limit 2 retains a second temporary on rejection. Limit 3 is the single
change in the control. These are compiler experiments. Release flags
remain unknown.

| Send | Target | Limit 3 | Limit 2 | Raw equal | Equal outside common RELA fields |
|---|---:|---:|---:|---:|---:|
| Listener | 525 | 461 | 525 | 451 | 451/501 |
| Execution | 424 | 392 | 424 | 361 | 361/384 |
| Mempool | 422 | 493 | 523 | unequal extent | unaligned |

Listener differences outside the six four-byte fields are confined to
+410..+466. The target moves the last word first, then the three vector
chunks with descending stores, then the tag. Rust stores the tag first,
then the chunks in ascending order, then the last word. The nine decoded
instructions agree as a multiset. Both reconstruct the same 64-byte
argument on the stack before the direct call at +469.

Execution differences outside ten common fields are confined to
+330..+359. #115 copies 168 bytes into rsp+16 then stores R12 at rsp+8.
Rust stores R12 before that copy. The memcpy displacement moves from
+350 to +355. Neither position is masked. The checker follows the
two calls independently to the memcpy import. Both senders match
through reservation, publication, wake and cleanup outside the identified
operands and rejection intervals. The checker compares code in original
order. Instruction order comparisons provide diagnostics only.

All common fields are four-byte PLT32 or GOTPCREL call operands with
addend -4. The checker verifies symbols, operand positions, destinations,
abort and cleanup GOT values, and unwind import. For both aligned
senders the FDEs agree beyond placement fields, including CFI. The
36- and 40-byte exception tables agree exactly. The mempool rebuild
inlines the ordinary rejected-item drop, leaving a call on unwind.
Its full body and source unwind are retained without aligned credit.

All three find_block callees (0x2cd0010, 0x2cd0390, 0x2ccfc90) agree
at 418/418 bytes outside four actual compiler fields each. The remaining
data operand reaches block.rs 361:36. Source path identity is open.
These already registered Tokio functions get no new credit. Local drop
bodies measure 477/622 and 626/945 at 0x2c995f0 and 0x2ca03a0.
The unwind drop at 0x2c9b1b0 agrees at 108/108 outside its six fields.
Its nested bindings are not requalified here. Other drop probes, linker
placement, the dynamic waker implementation, complete data and vtable
identity and the component denominator remain separate. Next isolate
the first-word store at 0x2ceddb2 and the inlining of Stored cleanup.

## Reproduce

Run from the checkout root on Linux x86-64 with Rust and Cargo 1.95.0,
Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33. The locked frame-send
build supplies Tokio 1.53.1 and tikv-jemallocator 0.6.0. The probe and
capture are never run. [build.sh](build.sh) preserves ThinLTO objects
in a new work directory. [check.py](check.py) compares two builds and
retains both unaltered bodies, the control and field positions. Controls
flip each native call operand or dynamic call opcode, plus the first and
last non-relocated bytes of the aligned bodies. The log is [here](offline.log).

```sh
p=research/work-items/RE-012-i3911-metered-send
w=work/i3911-metered-replay
bash "$p/build.sh" "$w"
python3 -B "$p/check.py" "$w" > "$w/offline.log"
diff -u "$p/offline.log" "$w/offline.log"
(cd "$p" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x2ceda40 --stop-address=0x2cee106 artifacts/node/115/hl-node
```
