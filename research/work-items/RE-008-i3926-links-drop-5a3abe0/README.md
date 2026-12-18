# RE-008 #3926 · Consensus worker with two pairs of senders

Linux x86-64 node #115
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Consensus, source baseline 6dd8ce53a3 with the forward-drop-5a3ad30
comparison functions. Which resources does the future behind 0x64b8f00
release when destroyed before completion?

## Evidence

The 32-byte vtable at ELF VA 0x64b8f00 contains two RELATIVE bindings.
Offset zero points to 0x5a3abe0. Size and alignment are 264 and 8.
The poll pointer at +24 resolves to 0x5a7d380. Its RIP-relative operands
at +0xa0 and +0x430 reference node/src/consensus/server.rs 167:55 and
172:36. The verifier checks all four vtable words on both sides,
following the object table through the constructor relocation.

The drop callback occupies the complete .text FDE [0x5a3abe0,0x5a3ad29).
It loads the byte at +0x100 in the future, takes separate drop paths for
states zero and three, and returns for the remaining states. Both live
paths reach 0x5a55820 on the base, release the reference at +0x20 via
slot 0x64e72c8 on the last count and drop +0x28 through 0x5a3aaf0.
The last two calls operate on +0x78 and +0xa0. They reach 0x5a3bd90 and
0x5a55620, respectively. The poll body makes those same five calls at
0x5a7dace through 0x5a7db00. When unwinding through the earlier fields,
the drop callback instead reaches 0x5a55ca0 on +0x78. The poll body
does this at 0x5a7dc13 too. This 60-byte helper drops the same last
two fields as a pair and also drops the second if the first unwinds.

## Implementation and comparison

The Rust model infers a 32-byte counted input, a shared resource, two
80-byte pairs of numbered and plain senders and an eight-byte capture.
A nested receive future can suspend. Its payload and the meaning of
the last word remain provisional. The pair types use the MIT Frame
and Numbered layouts from RE-008-node115-consensus-identity-batch-18.
The build uses that packet's allocator. Retention functions model other
owners. The poll probe borrows the captures and omits actual forwarding.

One new FDE, zero raw identical, one relocation-qualified. The compiled
destructor matches 264/329 bytes raw and 245/245 outside 21 four-byte
PLT32 or GOTPCREL fields. All addends are -4. Requiring the same symbol
for each repeated destination and placing the fields at the checked
addresses gives 329/329. The 60-byte helper at 0x5a55ca0 gives 42 raw,
40/40 outside five fields and 60/60 placed. It earns no additional
credit. The comparison checks the object and linked frame, CIE,
personality and LSDA against the target for both functions.

The log records the hashes, raw differences, all edges and unwind
records. Flipping one bit at every position in each body fails either
the code comparison or the destination check. Short and long extents
fail too. Adding one word to the input grows the future to 272 and
changes the destructor to 335 bytes.

## Reproduce

Use Linux x86-64, Python 3.12.3, rustc 1.95.0 (59807616e), LLVM 22.1.2,
GNU ld 2.42. The script checks the src/net-utils lockfile and builds its
channels dependencies offline with unwind support, including Tokio
1.53.1. The worker uses four codegen units, opt-level 3, overflow checks
and ThinLTO with inline threshold 225. The linker allows unresolved
allocator symbols for analysis. No probe executable or captured code
is run. Both clean builds reproduced offline.log from the repository root.

```sh
set -e
p=research/work-items/RE-008-i3926-links-drop-5a3abe0
(cd "$p" && sha256sum -c MANIFEST.sha256)
for n in 1 2; do
    out=work/links-drop-$n
    bash "$p/build.sh" "$out"
    python3 -B "$p/census.py" "$out" > "$out/result.log"
    cmp "$p/offline.log" "$out/result.log"
done
objdump -d -Mintel --start-address=0x5a3abe0 --stop-address=0x5a3ad29 artifacts/node/115/hl-node
objdump -d -Mintel --start-address=0x5a7d380 --stop-address=0x5a7dcdb artifacts/node/115/hl-node
```

## Results and limitations

This build leaves the poll at 1259/2395 bytes, the shared resource
destructor at 417/189, the input drop at 578/616, the frame pair at
259/240 and both buffer senders at 238/222 (compiled/target extents).
No partial body is counted. The resource type, message semantics, full
helper graph, data placement and component identity remain open. Next
compare 0x5a55820 with the receive queue specialization behind
0x5819f10. No gate change.
