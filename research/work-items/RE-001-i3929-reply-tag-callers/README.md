# When does a caller write tag 419 or forward a 112-byte reply?

RE-001 #3929, exchange and risk. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference a863ef7f09. Addresses are ELF virtual addresses.

The [reply drop comparison](../RE-001-node115-p05-reply-niche-drops/README.md)
already covers the outlined functions. It does not establish how the caller
selects inline cleanup and then writes a fresh tag. This packet checks the
following blocks against the pinned image, with no new registry entries.

| Caller FDE | Producer call site | Inline comparison | Separate call site | Outlined drop |
|---|---|---|---|---|
| 0x2c31c70 | 0x2c32449 | 0x2c3255a | 0x2c325f9 | 0x2c92f40 |
| 0x5573d40 | 0x55744c5 | 0x55745d6 | 0x5574675 | 0x562da70 |
| 0x55746e0 | 0x5574e65 | 0x5574f76 | 0x5575015 | 0x562da70 |

## Observations

Immediately after the producer call, the caller saves EAX in R13D and
reads the word at RSP+0xf0 into EAX, then ECX. Bytes `41 80 fd 11 0f 85`
test the saved low byte and take the branch on inequality with 17.
The comparison at the branch destination uses ECX, not the producer status.

For tag 419, the caller jumps past both cleanup calls. Tag 418 selects
RSP+0xf8, while all other tags select RSP+0xf0. The separate call uses
RSP+0xf0. Its callee makes the same three-way decision with the same
two destination addresses. In the first caller these are 0x2c89630
and 0x2c94f00, in the other two they are 0x5625690 and 0x5630000.

On the skip path or after normal return from cleanup, `45 88 6f 02`
stores the saved byte at R15+2 and `66 41 c7 07 a3 01` writes 419 at
R15. RAX then takes R15. In particular, 419 is also an output when
the input was 418. This interpretation assumes the ABI preservation
of R13 and R15. We do not infer the type of R15, the meaning of 17,
or runtime reachability of all tags.

## The status-17 path

The fallthrough blocks at 0x2c32466, 0x55744e2 and 0x5574e82 reload
R13B from RSP+0xf2, replacing the producer status. Six consecutive
16-byte moves and one final move stage the 109 bytes at offsets
3 through 111 relative to RSP+0xf0. The scratch base is RSP+0x300
in the first caller and RSP+0x1f0 in both others. The last move
starts at offset 96, overlapping offsets 96 through 98 of the
preceding move. Both copies carry the same source bytes.

The comparison `81 f9 a4 01 00 00` sends tag 420 to the same
three-byte writeback as the non-17 path. The third byte now comes
from the input. No tail store to R15 occurs on this branch. Otherwise
the staged tail is copied to R15+3, the original tag and third byte
are restored, and control skips the 419 store. This includes input
419, which also has output tag 419 but takes the full copy path.
The resulting 112-byte identity assumes ordinary disjoint buffers.

## Replay

From the root with the node #115 FDE index, Capstone 5.0.7 and Rust 1.95.0:

```sh
python3 research/work-items/RE-001-i3929-reply-tag-callers/verify.py
python3 -m unittest discover -s tests -p test_reply_tag_callers_115.py
```

[Offline output](offline.log) lists the address and bytes of each slice.
The verifier decodes from FDE starts to check instruction boundaries,
then checks exact operands, targets and branch joins. It flips bit zero
of each byte in turn. All 1,125 mutations fail across three 375-byte
checks, including the 32-byte outlined drop checked twice in different
caller contexts. These are 1,093 distinct bytes of static evidence.
The Rust model exercises all 65,536 tags and all 256 statuses at six
boundary tags. It checks the argument arithmetic and resulting bytes
separately from the disassembly. Only the local model executes.
No gate change requested. The origin of the producer status remains open.
