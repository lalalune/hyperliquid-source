# RE-005 #3912 · Recursive MultiSig writer at 0x4d920b0

Action-wire, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Verification base 783c219106, MIT Action source df04e8870d.
Can the 1,199-byte owned-buffer MessagePack arm be rebuilt with its
recursive call intact? One first-party FDE qualifies. No gate change.

## Evidence

[Object bytes](bodies.bin), [operands and frame records](comparison.json)
and [offline replay](offline.log) use ELF VAs with exclusive ends. At
0x4d86d80+29 the dispatcher references table 0x914994. Signed entry 52
selects 0x4d89278. This block advances RSI by eight, loads Action,
MultiSig, type and multiSig, and calls 0x4d920b0 at 0x4d892dd. Both builds
match the 106-byte block outside its five displacement fields and agree
on the four literal values and lengths.

The target spans [0x4d920b0, 0x4d9255f). Its first header selects 0x84
or 0x94 with the serializer flag at +0x1b. The tag value is written
in both modes. Only the map writes the tag key. The nested record uses
0x83 or 0x93. All offsets below identify the four-byte displacement
in the payload function, one byte past the opcode for E8 calls.

| Field | Target observation |
|---|---|
| +109, +133 | Tag writes through 0x57cf5d0 |
| +201, +325 | signatureChainId and the integer writer 0x4e1c4b0 |
| +423, +442 | UnvalidatedCollection and 0x52f3200, with four edges to 0x53d72b0 |
| +653, +666, +691 | multiSigUser, string writer and 0x537f780 |
| +718, +731, +752 | outerSigner, string writer and 0x57d63f0 |
| +775, +788, +809 | action, string writer and recursion into 0x4d86d80 |
| +898 through +1186 | Nine reserve calls to 0x5963a10 |

The nested action pointer at payload offset 0x18 loads after the key
write succeeds. The [other](../RE-005-i3912-multisig-owned-rmp/)
[builds](../RE-005-i3912-multisig-lower-rmp/) load it earlier, recurse
at +812 and move RBX to RAX on return. Both measure 1,205 bytes.
No credit here for either copy, the dispatcher or any helper.

## Implementation and comparison

[build.sh](build.sh) reuses the locked RE-010 rmp 0.8.14 harness and
the owned writer's two independent 20-byte address wrappers. It places
MultiSigAction with Action and marks rmp-serde 1.3.0's SerializeStruct
field method inline(always) in a scratch copy. Without the latter change
the 14-unit control calls a field helper and measures 1,170 bytes.
These are sufficient compilation conditions. The original module tree,
type names and inlining settings remain unknown.

With 14 and 24 units the same object text matches 1,121/1,199 bytes raw
and 1,103/1,103 outside five PC32 literals and 19 PLT32 calls, all width
four and addend -4. Zero raw-equal bodies and one relocation-qualified
body among one registered window. CIE and CFI agree with zero padding
delta and no LSDA. No vtable or indirect edge appears in the arm.
Symbol lookup uses full object names. The report drops the build-specific
ThinLTO .llvm.<digits> suffix on local symbols after resolution.
The log columns give units, address, extent, raw and fixed equal bytes,
CFI padding delta and LSDA size. The verifier checks literals, removes
each relocation in turn, flips every body byte (hash check inside fields),
and rejects truncation and the wrong caller offset.

The 24-unit build also matches all 8,766 fixed dispatcher bytes and
the table, with recursion at the same caller and child offsets. Its
string writer is 532 bytes. The 14-unit build matches the full 650-byte
string writer but its dispatcher is 10,569 bytes with the call field
at +9521 instead of +9566. Both match the integer, collection, first
address and reserve functions outside their own relocations. The
collection and its end helper have 44 and 28 LSDA bytes respectively.
Each build's second address wrapper is 114 bytes. A separate
[primitive-types H160 object](../RE-002-i3929-serde-prim-vendor-wave1/)
matches 0x57d63f0 in all 82 fixed bytes. Both address targets use
GOT 0x64e4d08 pointing at 0x2eabb50 and call 0x57cf5d0.

## Reproduce

From the repository root with Git history, cached locked dependencies,
Python 3.12.3, pyelftools 0.33, rustc 1.95.0 (59807616e), LLVM 22.1.2.
Use two fresh output directories. No captured binary or built driver runs.

```sh
p=research/work-items/RE-005-recursive-multisig-4d920b0
for d in work/aw28/first work/aw28/second; do
    bash "$p/build.sh" "$d"
    python3 -B "$p/check.py" "$d" >"$d/replay"
    diff -u "$p/offline.log" "$d/replay"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Remaining gaps

The nested Signature rebuild measures 848 versus 860 bytes. The
[separate comparison](../RE-005-i3912-alt-serializers-u10/) remains
independent. Other dispatcher arms, nested GOT and panic data, final
relocations and whole-ELF identity remain open. Next test whether placing
the outer address serializer with write_str yields the short return
path while preserving the checked branch for multiSigUser.
