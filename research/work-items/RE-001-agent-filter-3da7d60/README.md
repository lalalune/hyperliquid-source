# RE-001 #3914 · Named-agent retain filter at 0x3da7d60

Component l1-shared. Linux x86-64 node #115, ELF virtual addresses, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 489bb47ca4 plus the lane's [earlier probe](../RE-001-named-prune-3da7d60/).
Can the same code reproduce both scans, including the first scan's
hoisted timestamp loads? Only the vendored IndexMap owner lookup at
0x4716520..0x47166c5 receives a new registration. The independently
matched [first-party predicate](../RE-001-node115-l1shared-low-extra-prune/)
at 0x3da7d60..0x3da8138 keeps its existing registration from a66b600fa8.

## Reproduce

From the checkout root on Linux x86-64 with Python 3.12.3, pyelftools
0.33, rustc 1.95.0 and GNU binutils 2.42. The commands compile Rust and
read the ELFs statically. Neither executable runs.

```sh
D=research/work-items/RE-001-agent-filter-3da7d60
out=$(bash "$D/build.sh")
python3 -B "$D/census.py" "$out" >"$out/replay"
cmp "$D/offline.log" "$out/replay"
(cd "$D" && sha256sum -c MANIFEST.sha256)
readelf -Wr "$out/first/release/pending_prune"
for range in 3d97260:3d973ce 3da7d60:3da8138 3d3a760:3d3a92b 3d83c80:3d83cf8 370e9c0:370ead5 141e264:141e279 4716520:47166c5 45927a0:4592977 3ed2380:3ed24a2; do
    objdump -d -Mintel --start-address="0x${range%:*}" --stop-address="0x${range#*:}" artifacts/node/115/hl-node
done
```

The two fresh locked offline builds use the MIT [pending probe](../RE-001-node115-l1shared-low-pending-prune/probe/)
and its manifest and lockfile. The build copies this packet’s lib.rs and main.rs into work/.
Rust 2021, opt-level 3, ThinLTO, overflow checks, 16 CGUs, --emit-relocs.
The static reader comes from [primary approval](../RE-001-agent-approve-3be8990/census.py).
Use census.py with --write to reproduce bodies.bin and census.json.
For initial registration run `python3 -B "$D/register.py"` then `make catalogue`.

## Observations

Maintenance calls 0x3ed3100 at 0x3be8064. At 0x3ed3120 the wrapper
calls 0x3d97260. Both 0x3d97296 and 0x3d9732b call the same predicate.
After the owner query at 0x3da7d83, a miss branches to 0x3da7f9c,
copies addresses in pairs with a possible odd tail and returns false.
On a hit the empty vector bypasses the scans. For nonempty rows, loads
at 0x3da7dc8 and 0x3da7dcb read seconds and fractional seconds before
the first loop. A zero date skips removal. The signed day comparison
at 0x3da7e0e precedes unsigned comparisons. Equality survives at
0x3da7e2a and 0x3da7ef6. The second scan reads the time from memory
at 0x3da7ee7 and 0x3da7ef3, copying surviving 56-byte rows in order.
The call at 0x3da80b7 extends the same set through the fold also called
from 0x3d96fd6 and 0x3d97199.

The closure's twelve four-byte displacement offsets are relative to its start.
All have addend -4. The verifier resolves the following targets and the
corresponding probe symbols, checks GOT slots, imports and PLT jumps,
and requires repeated destinations to agree.

| Offset | Kind | Node destination |
| --- | --- | --- |
| 24 | PLT32 | owner query 0x4716520 |
| d3, 1bc | GOTPCREL | 0x64e9588 to 0x43bc600 |
| 109, 1f9, 3cc | GOTPCREL | 0x64df4a0 to 0x635de30 |
| 25f, 378 | GOTPCREL | 0x64df498 to 0x141e264 |
| 292 | GOTPCREL | 0x64df480 to 0x6355830 |
| 358 | PLT32 | removal fold 0x3d3a760 |
| 3a1 | GOTPCREL | memmove at 0x64df568 |
| 3d4 | PLT32 | _Unwind_Resume via 0x63f0a50 |

## Inference and comparison

The independent model keeps an owner only if its remaining agent list
is nonempty and the owner exists. A missing expiry survives for an
existing owner. The comparison uses a by-value copy of now inside the
predicate, before testing the optional timestamp. Dereferencing now
inside is_some_and instead gave 755/944 outside aligned fields and
two shifted calls in the earlier packet. Copying now before the test
also restores the first grow and deallocation displacements to +0xd3
and +0x109 and removes both LSDA differences. The source form is inferred.

| Complete FDE start | Raw equal | Equal outside fields | Role |
| --- | ---: | ---: | --- |
| 0x3da7d60 | 938/984 | 936/936 | named-agent predicate |
| 0x3d97260 | 341/366 | 338/338 | retain parent |
| 0x3d3a760 | 439/459 | 439/439 | shared removal fold |
| 0x3d83c80 | 112/120 | 112/112 | bucket disposal |
| 0x370e9c0 | 254/277 | 253/253 | vacant insertion |
| 0x141e264 | 13/21 | 13/13 | allocation error |
| 0x4716520 | 406/421 | 405/405 | owner lookup |
| 0x45927a0 | 471/471 | 471/471 | DefaultHasher write |
| 0x3ed2380 | 258/290 | 258/258 | bucket lookup |

The two builds agree on linked .text, all nine bodies and records.
Only 46 four-byte relocation operands are excluded across nine bodies.
The insertion's two PC32 references resolve to the same 32-byte
assertion and btree/node.rs line 670 column 9 in both ELFs. At
0x3d83c9d the disposal loop loads sdallocx into r13, calls it at
0x3d83cc9 and tail-jumps through the same slot at 0x3d83ce8.
census.json retains raw hashes, differences, field destinations and
frame bytes. Controls flip one bit per target byte, reject both one-byte
extent changes per body and reject 92 wrong field destinations.

The three exception tables agree byte for byte. The other six FDEs
have no LSDA. Compare CIEs outside the personality field [19,23)
where present, and FDEs outside [0,12), LSDA references [17,21)
where present and trailing zero padding. Personality slots are resolved.
No new credit for the parent, fold, disposal, insertion, allocation error or hasher. No vtable edge observed.

## Owner lookup

0x4716520 tests the count at +0x10. Zero returns immediately. One
compares 16+4 bytes against the bucket at +8 and returns index zero
on equality. Larger counts use a 20-byte write at 0x47165c0 and
call the bucket lookup at 0x47166b8. The two PC32 fields at +0x5a
and +0x6c point to 0x4522f0 and 0x4511c0. Both 16-byte constants
agree exactly. The PLT32 fields at +0xa1 and +0x199 resolve to
0x45927a0 and 0x3ed2380. The latter has the same 290-byte extent and
32 raw differences, confined to eight relocation fields. Four PC32 references resolve to
hashbrown raw/mod.rs at 89:9, 1886:29 and 88:9 and IndexMap map/core.rs
at 59:35. The check compares path suffixes, lines and columns. The
other four GOTPCREL references reach three overflow calls through
0x64df520 and one bounds failure through 0x64df620. No additional credit for either child.

With just one concrete key the earlier build reached a five-byte
thunk followed by a 419-byte function. Inlining the hash method gave
482 bytes. The final probe defines a const-generic key and takes
function pointers to 16- and 32-byte lookups beside the 20-byte
owner probe. This keeps DefaultHasher::write shared and out of line.
The filter now calls the matching lookup directly. The sibling key
types are compilation controls, not claims about the node's owner data.

## Open questions

Vector growth is 48 versus 100 bytes, malloc 178 versus 194 and
sdallocx 152 versus 165. The check stops at the recursive insertion
edge to 0x34bd400. Next compare the 100-byte vector growth body at 0x43bc600. No transitive helper, whole-ELF or component identity claim.
No gate change.
