# RE-005 #3912 · Inline global vote cleanup in Action at 0x3d0ac90

Component action-wire, Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference 46381636e5 plus RE-005-i3912-action-drop. Can the larger
MultiSigPayload cleanup be reproduced with the vote switch inlined?

## Evidence

ELF VAs. The reader at 0x39b8f20 enters FDE 0x1257b40 at 0x3d0ac90
via 0x39ba2d4 and 0x39ba2f6. The FDE ends at 0x3d0bfe2 exclusive.
The 228 relative entries fall into four adjacent tables. The object
reader records the whole remaining section from each reference. The
checker tests each indexed prefix for bounds and checks all offsets.

| Table | Count | Base | PC32 operand | Addend |
|---|---:|---|---:|---:|
| Action | 90 | 0x7b8d5c | +54 | -4 |
| Hip3DeployAction | 17 | 0x7b8ec4 | +367 | 356 |
| SpotDeployAction | 11 | 0x7b8f08 | +1230 | 424 |
| VoteGlobalAction | 110 | 0x7b8f34 | +1641 | 468 |

Action slot 19 selects +1615. The global vote slot 10 adds 8 to
the pointer and jumps to +0x887, sharing the tree tail that reaches
0x3930d60. Slot 89 loads the optional capacity at +24. At +3852
the target copies and negates it and branches on overflow or no
carry. The profile without the retained reference oracle cleanup
uses a signed check, five bytes shorter. No claim of equivalent
behavior for invalid in-memory capacities.

The first two Hip3 slots share +380. Operand +385 and the vote
request operand +3823 both use 0x3d10280. The named source helpers
are separate, and both agree with that 48-byte target outside fields.
The Star destination at operand +2978 is 0x3d0f7d0 and also matches.

## Implementation and comparison

build.sh uses a work copy of the MIT Rust payloads. It adapts the
Action drop probe by keeping the validator vote and both register
requests available separately and allowing the global vote drop to
inline. It retains the two optional decimal drops and the reference
oracle change cleanup. The child address set uses a unit map as a
destruction stand-in. The vote L_ key uses the four-byte Asset wrapper
shared with the child asset set. Using bare u32 gives 4,962 bytes.
Omitting the reference oracle retention gives 4,941. These layout
probes establish neither a wire schema nor original source identity.

Two independent builds reproduce one body and comparison.json.
4,393/4,946 raw and 4,350/4,350 outside four-byte relocation fields.
Along with the four PC32 fields, the mask includes 74 GOTPCREL
operands for sdallocx and panic_in_cleanup and 71 PLT32 operands,
all with addend -4 except the table addends above. CIE, CFI and
268 LSDA bytes agree. No vtable identified. Nine PLT32 edges reach
unwind resume, 56 agree outside helper relocations and four have
fixed differences. The two extent gaps reach 0x392fe20 and 0x3d0d8f0.
No helper credit or final linkage claim. Table reversal, truncation
and fixed corruption fail. A masked change survives.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and Cargo 1.95.0.
From repository root use both locked dependency directories from
RE-005-i3912-action-u8. ThinLTO, import limit 200, opt-level 3,
overflow checks, 16 codegen units, true linker. Static comparisons only.

```sh
p=research/work-items/RE-005-i3912-inline-global-vote-drop
for s in '' b; do
    for m in full oracle key; do
        bash "$p/build.sh" work/lv71$s-$m work/deps71$s "$m"
    done
    python3 -B "$p/check.py" --build work/lv71$s-{full,oracle,key}
done
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use Bash with fresh work paths. Add --write on the first comparison
to regenerate, then --register and make catalogue. No gate change.
Next isolate the 357 vs 426 mismatch at 0x3d0d8f0.
