# RE-008 #3928 · Does the stake history tree include the cutoff?

Staking, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 673fc4ffc7. All addresses are ELF VAs. Static comparison only.

## Evidence

The seven E8 candidates for [0x3be6f50, 0x3be71fc) include delegation
at 0x3c35145 and peer jailing at 0x3c3c55d. The lookup tests the root at
0x3be6fa0. With the result pointer in RDI, root in RSI, height in RDX
and cutoff in RCX it calls [0x35c1a40, 0x35c1c18) at 0x3be6fb5. This
is the only E8/E9 candidate to that helper in .text. The scan alone
does not establish instruction boundaries or exclude indirect calls.
The nonempty path returns edge nodes at +0 and +24 with indices at
+16 and +40. The caller consumes the upper edge and backs up an entry.

Equality at 0x35c1a75 takes the incremented index and sets EDI to 3
at 0x35c1ab3. Equality at 0x35c1b49 repeats this at 0x35c1b6f.
The indexed jumps at 0x35c1ae8 and 0x35c1c15 use the same signed
offset table at 0x797cec. All four compiler PC32 entries resolve.

| Index | Destination | Observed action |
|---|---|---|
| 0 | 0x35c1b20 | Compare again, include an equal key |
| 1 | 0x35c1b80 | Compare again, stop before equality |
| 2 | 0x35c1bd4 | Take the node length |
| 3 | 0x35c1bf0 | Retain zero after descending to the right child |

Thus the right edge on equality includes the matching separator but
excludes greater descendants. The emitted table contains all four
cases. The inclusive path only needs 0 and 3. The 0x37a length and
0x380 child offsets agree with 8-byte keys and 72-byte opaque values.

## Implementation and comparison

The [earlier lookup](../RE-008-node115-staking-crate-map/stake-history-cutoff/)
measured a 644-byte shared and 956-byte inline caller. Here census.py
uses the same Rust resolve method from
src/node115-staking/src/snapshot/history.rs and the lookup wrapper from
that packet's body.rs. It omits the second consumer and unrelated
application methods. The only library is the rustc 1.95.0 sysroot.
ThinLTO with import limit 100 and inline threshold 300 keeps the root
check in lookup and isolates find_leaf_edges_spanning_range.

| Rust candidate | Caller bytes | Helper bytes |
|---|---:|---:|
| Included, 72-byte value | 666 | 472 |
| Excluded, 72-byte value | 666 | 363 |
| Included, 64-byte value | 623 | 504 |
| Included, 80-byte value | 639 | 504 |
| #115 | 684 | 472 |

The exclusive control changes just the tree range to `..cutoff`.
Its unrelocated caller is byte-identical to the inclusive build.
Only following the PLT32 symbol distinguishes those two implementations.
The inclusive helper matches 468/472 raw bytes. Its single PC32 at
+157 with addend -4 resolves to 0x797cec. Applying S+A-P to this
field and the four table entries gives 472/472 code and 16/16 data.
bodies.bin preserves the original compiler section. census.json retains
raw controls, caller and target, relocations, placed bytes and CFI.
CIE 0xca6ed8 and FDE 0xdde190 agree with the compiler CIE and FDE
from the range field onward after checking the two target links.
There is no LSDA or further call or vtable edge in the helper.

Only one of 82 same-size .text FDEs matches outside +157..+161.
0x4d38fd0 and 0x4d391b0 each differ at 18 other positions. No peer
credit. Controls reject a bit flip in every code and table byte,
truncation, shifted starts, wrong destinations and exchanged cases.
bounds.rs tests both bound choices at all keys and gaps through
2,048 entries, activation at 2000 and saturation. It runs only our
independent builds. These tests supplement the static comparison.

## Reproduce

From repository root on Linux x86-64 with Python 3.12.3, pyelftools
0.33 and rustc 1.95.0 (59807616e). FLAGS in census.py gives the exact
compiler invocation. Objects are saved before linking in temporary
directories under work/. Add --write to regenerate the JSON and binary.

~~~sh
p=research/work-items/RE-008-staking-history-tree-35c1a40
elf=artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x3be6f50 --stop-address=0x3be71fc "$elf"
objdump -d -Mintel --start-address=0x35c1a40 --stop-address=0x35c1c18 "$elf"
objdump -s --start-address=0x797cec --stop-address=0x797cfc "$elf"
python3 -B "$p/census.py" >work/history-tree.log
cmp "$p/offline.log" work/history-tree.log
(cd "$p" && sha256sum -c MANIFEST.sha256)
~~~

One relocation-qualified rust-alloc dependency. Zero first-party
matches. The 666-byte caller folds the anchor saturation into one add
and conditional move and orders the error paths differently. Its
relocations, LSDA and CFI remain open, as do the payload fields,
whole-component denominator and linked layout. No gate change.
Next isolate the overflow fallback at 0x3be6f5e and the range iterator
cleanup paths before repeating the caller comparison.
