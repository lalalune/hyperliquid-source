# RE-004 #3913 · Two consumers of the extended segmented volume fold

Fees, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working revision ac955e3b4186b750d6148f9bb9416beebde67ccb. MIT.
Static ELF inspection and offline tests of independent Rust only.

## Evidence

The [extended probe](../extended-layout/README.md) verified four incoming
calls. It stopped at the fold result. [consumers.rs](consumers.rs) now
connects two specific normal paths to that implementation, from a resolved
batch lookup through the first decision or the R9 join. ELF VAs below.
[records.json](records.json) contains the containing FDEs, three exact code
spans and the differential vectors. No whole caller identity claim.

* Inside 0x55cfa30..0x55cfe8b, at 0x55cfb29 the key at R14 goes to
  descriptor+49 and a temporary. The lookup uses R15+0x47c8 and the
  temporary. The 0x55cfb9d call returns a u64 in RAX. The unsigned JBE
  at 0x55cfba8 continues at 0x55cfbb6 through 2,000,000,000 inclusive.
  Above it the caller stores the word 0x119 at R13 and jumps to 0x55cfe2b.
  The earlier 0x118 branch is excluded.
* Inside 0x560b9f0..0x560c76b, 0x560c294 loads the maps into R14.
  The key behind stack+0x20 is copied for lookup and reloaded for the
  descriptor. On ordinary immutable inputs it is the same key.
  After 0x560c33b the unsigned JAE selects 0x560c3c2 for values at least
  10,000,000. Otherwise R9 is cleared. The upper path multiplies by
  0xdbe6fecebdedd5bf, shifts the high half by 33, caps the quotient at
  70 with CMOVB and adds 10. The paths join at 0x560c3e5.

Both paths call 0x4716880, put its result at descriptor+8, set both tags
to one, clear the pointers at +16 and +32, and call 0x5ab80d0 with seed
zero. The projection treats the lookup result as a nullable batch. It
does not read unused end pointers. The name allowance refers only to R9.
Neither the later use of R9 nor final action acceptance is established here.

## Implementation and comparison

The Rust paths use integer division. The oracle decodes the unsigned branches,
immediates and multiply/shift sequence with Capstone and uses a full-width
product. For D = 10^10 and multiplier M, D M = 2^97 + 2,912,099,328.
For every u64 x the excess times x is less than 2^97. The added fraction
is therefore less than 1/D, too small to carry even the largest residue.
This proves division by D throughout the domain.

Each build matched 448/448 outputs including both sides and equality for
every quotient step through the cap and one beyond, the gate boundaries,
high-bit inputs, missing keys, empty and missing batches, repeated keys
and overflow. Vector fields are leading spot scaled value, child perp scaled
value, then optional count and key bytes. Key 1 is the leading user, 2 the
child and 3 missing. Outputs are the stored word (zero for continuation)
and R9 from separate invocations. Seven controlled branch, call, selection
and tag corruptions were rejected independently of the whole-file hash.
The diagnostic text is local and uncredited.

## Reproduce

Use the [locked build](../extended-layout/build.sh) from repository root,
Rust 1.95.0, Python 3.12.3, Capstone 5.0.7 and pyelftools 0.33 on Linux
x86-64. The run used the same build directory after verifying unchanged
sources and replaying the caller comparison on the synced revision.

```bash
p=research/work-items/RE-004-i3913-b-segments
c=$p/extended-consumers
out=$(bash "$p/extended-layout/build.sh")
python3 -B "$p/extended-layout/replay.py" "$out" >"$out/fold.json"
cmp "$p/extended-layout/records.json" "$out/fold.json"
bash "$c/run.sh" "$out" >"$out/consumers.json"
cmp "$c/records.json" "$out/consumers.json"
(cd "$c" && sha256sum -c MANIFEST.sha256)
```

The debug and ThinLTO release runners use overflow checks and static relocation.
No executable bytes were compared for the enclosing callers and no mask,
registration or gate is requested. The compact historical build failure in
the sibling packet remains open. Next trace R9 from the join to its consumer
and establish which earlier branches can enter this path.
