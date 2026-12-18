# RE-001 #3914 · Direct hash input and deadline insertion at 0x3be8210

Component l1-shared, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base b462817d9f plus the [schedule packet](../RE-001-agent-key-3be81e5/)
at tree c997543d78301f03372a4005d012c43dfcac1536. Partial static reconstruction.
Can one link restore the direct key address and its second copy, preserve
the nonce floor, and reach the same writer in both map operations?

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0
(59807616e), Python 3.12, Capstone 5.0.7, pyelftools 0.33 and binutils 2.42.

```sh
D=research/work-items/RE-001-agent-defer-3be8210
tmp=$(bash "$D/build.sh")
python3 -B "$D/replay.py" "$tmp" >"$tmp/replay.log"
cmp "$D/offline.log" "$tmp/replay.log"
(cd "$D" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3be7fc0 --stop-address=0x3be8654 artifacts/node/115/hl-node
objdump -dr -Mintel --start-address=0x3cc10 --stop-address=0x3d2a4 "$tmp/first/release/pending_prune"
```

[build.sh](build.sh) starts with two independent schedule builds using
[allocator.lock](../RE-001-agent-tree-inserts/allocator.lock), release
optimization 3, overflow checks, ThinLTO, 2 library and 16 binary codegen
units and retained relocations. Both variants add #[inline] to Key<N>::hash
and call an inline function taking the pending set, agent and time.
[local.rs](local.rs) first computes a local deadline. [defer.rs](defer.rs)
evaluates the same expression in the inserted tuple. These are independent
Rust hypotheses. No captured or rebuilt program runs. The static checker
requires equal comparison records and bodies from both builds. Pass
--write to regenerate [records.json](records.json), [body.bin](body.bin)
and [trees.bin](trees.bin). The last file is indexed by insertions.rows.

## Evidence

All addresses are ELF VAs. The call at 0x2be4149 uses 0x64e7908 to reach
FDE [0x3be7fc0,0x3be8654). The probe FDE is [0x3cc10,0x3d2a4).
[Raw results](offline.log) include the .text digests of all three links.

| Build | Raw agreement of 1,684 | Hash disp32 offset | Hash argument |
|---|---:|---:|---|
| Schedule | 868 | +0x252 | stack copy |
| Local | 713 | +0x23d | direct at +0x211 |
| Tuple | 1,358 | +0x251 | direct at +0x225 |

The tuple build and node both use the cursor's node pointer in rax and
five times the index in rcx. At 0x3be81e5, `48 8d 54 c8 1c` puts the
second address in rdx. Both retain the full pair at rsp+0x100 and copy
the second 20 bytes to rsp+0x130. After the hash at 0x3be8210, the
stack copy supplies the lookup key. Both occupied and vacant paths
guard the index and join at +0x35d. The 6.0 literal at 0x458e08, three
time calls and maximum fallback at 0x4679d0 agree. All three fallback
branches go to +0x190. Success goes to +0x1a2. Both paths copy the
12-byte time after the first address before calling 0x3900d60 at
+0x1d5. The nonce sweep still takes the address of rsp+0xf8.

The [maintenance verifier](../RE-001-agent-maintenance-3be7fc0/verify.py)
and [tree verifier](../RE-001-agent-tree-inserts/verify.py) previously
required PLT32 against a named function with addend -4. This link
instead uses the .text section at both 0x4717440+117 and 0x4716520+161.
In each case the decoded call and section value 0x28070 plus addend
80108 plus 4 resolve to 0x3b960, a 471-byte DefaultHasher::write
symbol in that section. The whole writer equals 0x45927a0 raw.
Four controls per call change kind, addend, destination or both
addend and destination. The last case keeps the relocation arithmetic
valid but lands inside the function.

## Comparison and limits

[replay.py](replay.py) resolves all 31 references and checks all 15
exception routes. Within the four instruction ranges below only the
listed counts of four-byte displacements are excluded. The exact offsets
and destinations are in records.json under references. Each byte in
these ranges is changed once and must fail equality or destination
checking. The maintenance pass separately rejects 66 reference and
extent controls on the two sides.

| Target range, end excluded | Raw | Equal outside fields | Fields |
|---|---:|---:|---:|
| 0x3be7fc0..0x3be847a | 1153/1210 | 1150/1150 | 15 |
| 0x3be84d7..0x3be8503 | 42/44 | 40/40 | 1 |
| 0x3be8560..0x3be85a4 | 58/68 | 56/56 | 3 |
| 0x3be8610..0x3be8654 | 47/68 | 44/44 | 6 |

The other 294 bytes span the two 93-byte cursor initializations and
108 bytes of exception code and alignment. The target skips unused
stores on null roots, while the probe uses setne and stores all nine
words. At +0x5e4 the target saves rax in rbx and jumps to +0x666.
The probe jumps to +0x62c for the same save and then to +0x666.
Six displacement fields move three bytes earlier. The LSDA differs
and the rebuilt FDE has four additional trailing CFA nops. No parent
range is registered or counted as a function.

The same ELF gives 23,412/25,147 raw and 23,375/23,375 outside 443
checked fields across 39 distinct helper and loop FDEs. Both copies
of 0x43bd550 at 0x32be0 and 0x3d2e0 are checked and counted once.
The shared insertion at 0x3900d60 maps to 0x3a9a0 throughout. Neither
938-byte cursor matches in this configuration. The source grouping
and compiler choices remain inferences. No new window, complete
component denominator, recursive data or vtable closure, whole-ELF
equivalence or gate change follows. Next isolate how the drop paths
at 0x3be847a and 0x3be8503 preserve the null-root branches seen in
0x3935f50 while retaining the direct hash.
