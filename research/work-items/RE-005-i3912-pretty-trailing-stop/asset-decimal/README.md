# RE-005 #3912 · Can the trailingStop asset write skip its copy?

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2fbe341173b161355d9992ac3e058aefd1ae8ff1. Static ELF VAs.

## Evidence

The parent comparison left two instruction bytes unresolved in the
decimal helper. At 0x46d41f5 the caller retains payload dword +0x50 in
ebp across the asset key. After writing colon and space it passes edi
and rsp+0x20 to 0x46ef430 at 0x46d424f. It saves the returned length in
r15, checks remaining capacity and tests r15 at 0x46d426a. The branch
to 0x46d4282 cannot skip copying after normal return. The reserve path
at 0x46d4889 saves the pointer across 0x43bd910 and rejoins at 0x46d426f.
The copy uses the memcpy slot 0x64df508 identified in ../px-return.

The complete 321-byte helper uses a ten-byte buffer. Its multiply and
shift divide by 10000. For scale S = 2^45, multiplier m and any u32 x,
0 <= x*(10000*m-S) < S. Thus the excess in x*m/S above x/10000
is less than 1/10000 and cannot cross the next integer. The loop
continues for input above 99999999 before replacing it by the quotient.
At most two groups of four digits are stored. Replay exhausts every
four-digit split and every possible leading group, including zero.
The returned suffix starts at index 0 through 9 and rdx is 10 minus
that index. This inference assumes valid disjoint storage and returning
helpers. It does not establish successful allocation.

## Implementation and comparison

The ordinary Rust build calls its own digits symbol at the same caller
offset. The complete helper matches 291/321 raw and 291/293 excluding
only seven RIP-relative disp32 operands at decimal offsets 31, 232,
261, 298, 304, 311 and 317. This is a diagnostic comparison. The
three references resolve to identical 200-byte tables. Panic locations
agree at 215 column 1 but path and panic body hashes differ. The CIE
and FDE program agree under the parent reader's address exclusions.
At +273 node cmp 10 followed by unsigned ja and build cmp 11 followed
by jae have identical taken sets over all u64. Both branches consume
the flags immediately. The return sequence overwrites flags with sub.
Offsets 276 and 277 remain unequal and unmasked.

## Reproduce

From root with Python 3.12.3, Capstone 5.0.7, pyelftools 0.33 and the
parent's locked offline Rust 1.95.0 profile. Two driver builds share
the dependency cache. Only static reads of the linked outputs.

```sh
d=research/work-items/RE-005-i3912-pretty-trailing-stop
p=$d/asset-decimal
bash "$d/build.sh" work/i3912fresh
CARGO_TARGET_DIR=$PWD/work/i3912fresh/deps bash "$d/build.sh" work/i3912repeat
python3 -B "$p/replay.py" work/i3912fresh work/i3912repeat | diff -u "$p/offline.log" -
```

The log preserves both linked helper bodies, target disassembly, raw
differences, boundaries and five rejected one-bit edits including both
residual bytes. Associate existing node115-json-bytes-number-46ef430
with 0x46d424f. No new registration or gate. Parent layout, nested panic
code and whole ELF identity remain open. Next isolate the activationPx
ordering difference in the direct Option build.
