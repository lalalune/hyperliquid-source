# RE-001 #3914 · Named-agent expiry and ordered removal at 0x3da7d60

Component l1-shared, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c2acd4344d. Can one compiled retain pass reproduce the optional removal
vector, the parent and the shared ordered fold? The previous
[prune packet](../RE-010-node115-agent-prune-retain/) matched the parent
but left the closure at 991 bytes, with the capacity test missing.
This packet retains that negative result and compares the three full
functions together. Only the shared fold is newly registered.

## Reproduce

Run from the repository root on Linux x86-64 with rustc 1.95.0,
Python 3.12.3, pyelftools 0.33 and GNU binutils 2.42. Both ELFs are
read statically. The commands do not run the compiled probe or the node.

```sh
D=research/work-items/RE-001-named-prune-3da7d60
tmp=$(bash "$D/build.sh")
python3 -B "$D/census.py" "$tmp"
(cd "$D" && sha256sum -c MANIFEST.sha256)
readelf -Wr "$tmp/first/release/pending_prune"
for span in 3d97260:3d973ce 3da7d60:3da8138 3d3a760:3d3a92b; do
    objdump -d -Mintel --start-address="0x${span%:*}" --stop-address="0x${span#*:}" artifacts/node/115/hl-node
done
python3 -B tools/byte_window_overlaps.py
```

The two clean builds reuse the MIT [pending harness](../RE-001-node115-l1shared-low-pending-prune/probe/)
and its unchanged lockfile, replacing only main.rs in work/. The binary
uses 16 CGUs, ThinLTO, opt-level 3, overflow checks and --emit-relocs.
The sibling merge operation provides a second caller of the same fold.
The ELF reader comes from [primary approval](../RE-001-agent-approve-3be8990/census.py).
Use census.py with --write to regenerate bodies.bin and census.json.
The packet's register.py runs the census registrar and shard tool on
the rust-alloc delta. Stage the packet and run make catalogue after registration.

## Observations

All addresses are ELF virtual addresses, ends exclusive. The calls at
0x3be8064 and 0x3ed3120 lead through 0x3ed3100 into the parent. Both
0x3d97296 and 0x3d9732b call the same closure. Its initial loads fetch
both context pointers before the owner lookup at 0x3da7d83. On a hit,
a zero date survives. At 0x3da7e0e the signed day comparison precedes
unsigned seconds and fractional comparisons. Equality skips removal at
0x3da7e2a. The second scan uses the same boundary at 0x3da7ef6.
The first removal grows the temporary vector through 0x64e9588 and
copies twenty bytes. Survivors move in 56-byte units. At 0x3da7f74 the
new count is written. The test at 0x3da7f87 uses NEG followed by JO,
which bypasses the fold for capacity 0x8000000000000000.

On a lookup miss the code instead allocates for 20 times the count,
copies addresses in pairs plus an odd tail and clears the return flag.
Both paths reach the call at 0x3da80b7. The pending pass also reaches
0x3d3a760 at 0x3d96fd6 and 0x3d97199. These three calls share one function.
It loads memcmp through 0x64dfb50 into r12 (+0x2f displacement, call
at +0x10a), inserts through 0x370e9c0 and releases the vector through
0x64df4a0. Unwind resumes through 0x63f0a50. The two other pending
calls are checked against the target only.

## Inference and comparison

The model returns a keep flag together with Option<Vec<Address>> and
extends one BTreeSet. This accounts for the capacity sentinel even
though the model always supplies Some. It does not prove None is
reachable. Destructuring the context by value and separating the
expiry predicate reproduced the early pointer loads and the second
scan. A direct is_some_and predicate in the original allocator harness
gave 979 bytes. The source grouping and type names remain inferences.

| Complete FDE | Raw equal | Equal outside aligned fields | Disposition |
| --- | ---: | ---: | --- |
| 0x3d97260..0x3d973ce | 341/366 | 338/338 | existing rust-alloc parent |
| 0x3da7d60..0x3da8138 | 756/984 | 755/944 | rejected |
| 0x3d3a760..0x3d3a92b | 439/459 | 439/439 | one rust-alloc dependency |

Both builds agree on .text, symbols, relocation records and bodies.
census.json contains the raw differences and both hashes per body.
All 24 references use four-byte PLT32 or GOTPCREL fields with addend
-4. All destinations are checked, including the relationships between
the three symbols. Only aligned fields are excluded, seven in the
parent, ten in the closure and five in the fold. Closure offsets
+0xd2 and +0x108 map to +0xd3 and +0x109 in the node. Both shifted
operands remain in the comparison. No register, jump or padding masks.
Controls flip each byte of the two matching bodies, reject one-byte
extent changes and check twelve redirected closure calls.

The closure's remaining 189 differences outside aligned fields lie
in [104,304). The node hoists seconds and nanos before the first
loop and the probe reads them in that loop. The first grow call is
one byte earlier in the probe. Its LSDA differs at bytes 5 and 9.
Parent and fold LSDAs agree. The verifier checks the personality
slots, compares CIEs outside [19,23) and compares FDE range and
instructions outside [0,12), [17,21) and trailing zero padding.

## Limits

The owner lookup reaches a five-byte tail jump in the probe, then
419 bytes versus 421 in the node. Grow is 48 versus 100 bytes,
malloc 178 versus 194 and sdallocx 152 versus 165. Equal extents
for the drop, allocation error and vacant insertion helpers do not
establish their transitive identity. No vtable edge was observed.
No first-party credit or gate change. Next isolate the first loop's
time loads while retaining the second loop's memory comparisons.
