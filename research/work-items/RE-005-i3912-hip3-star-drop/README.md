# RE-005 #3912 · Hip3StarOperation cleanup in Action

Component action-wire, Linux x86-64 artifacts/node/115/hl-node #115,
SHA-256 a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Reference def114e978 with RE-005-i3912-action-u8. Which of the
Hip3StarOperation drop instances do the enclosing destructors tail-call?

## Evidence

ELF VAs, each target extent [start, start + 290). The caller's
90-entry relative table is indexed after a decrement. Slot 67
leads to a byte load at +8 of the value, a comparison against 16
and an unsigned above branch to the last Hip3DeployAction variant.
That arm conditionally frees the dex string at +128/+136 via the
sdallocx slot, adds 16 to the base and tail-jumps to the operation
drop. The slots are internal cleanup indices, independent of the wire
tags. offline.log records each table VA, branch path and FDE.

| Caller | E9 | Target | FDE | Raw |
|---|---|---|---|---:|
| 0x26aede0 | 0x26af9d5 | 0x26b2ba0 | 0x112eb10 | 262 |
| 0x277eab0 | 0x277f6a5 | 0x27814c0 | 0x113aec0 | 262 |
| 0x2ab23d0 | 0x2ab3008 | 0x2abb030 | 0x1178bd0 | 262 |
| 0x2df7e50 | 0x2df8a51 | 0x2dfdb10 | 0x11b086c | 262 |
| 0x30277e0 | 0x30283a7 | 0x302cb40 | 0x11ce598 | 263 |
| 0x3d0ac90 | 0x3d0b831 | 0x3d0f7d0 | 0x1258718 | 263 |
| 0x3d58190 | 0x3d58d57 | 0x3d59fe0 | 0x125cd90 | 263 |
| 0x3d8e910 | 0x3d8f5ad | 0x3d92530 | 0x1267418 | 263 |
| 0x3f3a380 | 0x3f3af47 | 0x3f3f800 | 0x127c530 | 263 |

## Implementation and comparison

The Rust probe in RE-005-i3912-hip3-prices-drop mode proxy shares
the wrapped price map and makes CancelAll.assets optional. Two local
definitions of the 290-byte operation drop occur with 4,853 and
4,757-byte Action drops. Each enclosing object independently ties
slot 67 to the same branch, deallocation, adjusted argument and
symbol relocation. The stack restores differ from the targets. A
141-byte definition with the same symbol in another object fails
the extent test. No full enclosing destructor match is claimed.

Two independent builds reproduce comparison.json and bodies.bin.
There is one compiled body, reused eight times across nine disjoint
FDEs. 2,363/2,610 bytes agree raw, 2,358/2,358 outside seven four-byte
fields per body with addend -4. CIE, CFI and 20 LSDA bytes agree.
No vtable identified. The PC32 table has six entries with offsets
248, 248, 248, 90, 213 and 144. Three GOTPCREL sites use 0x64df4a0
for sdallocx at 0x635de30. One PLT32 goes to 0x63f0a50 for unwind
resume and the other two go to the tree and ring destructors.
Swapping table entries, truncating the body and corrupting fixed
bytes at dispatch, cleanup and unwind sites fail replay.

The first four use 0x2471fd0 and 0x24fa670. The remaining five use
0x3931430 and 0x45913c0. Both 275-byte VecDeque drops match the
probe outside relocations. The probe's BTreeMap drop is 243 bytes
against 248. The independent 248-byte alloc rebuild in
RE-002-node115-collections-monomorph-census matches both outside
its three relocation fields. check.py verifies this separately
and enforces the RE-010 rule h callee check across all nine copies.
No new helper credit. The exact tree specialization, transitive
helpers, enclosing layouts and final linkage remain unresolved.

## Reproduce

Linux x86-64, Python 3.12.3, pyelftools 0.33, rustc and Cargo 1.95.0.
Use two clean locked dependency directories from the Action byte
packet. The Hip3 probe uses 16 codegen units, opt-level 3, overflow
checks, ThinLTO and import limit 200. All commands from repository
root. No captured binary or compiled probe executed.

```sh
p=research/work-items/RE-005-i3912-hip3-star-drop
a=research/work-items/RE-005-i3912-action-u8
h=research/work-items/RE-005-i3912-hip3-prices-drop
for suffix in '' b; do
    bash "$a/build.sh" work/clean71$suffix work/deps71$suffix
    bash "$h/build.sh" work/star71$suffix work/deps71$suffix proxy
    python3 -B "$p/check.py" --build work/star71$suffix
done
python3 -B "$p/check.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 tools/byte_window_overlaps.py
```

Use --write on the first replay to regenerate, then --register and
make catalogue before registration review. No gate change. Next
isolate the stack and inlining differences in 0x3d0ac90.
