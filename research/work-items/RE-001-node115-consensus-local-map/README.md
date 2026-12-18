# RE-001 #3929 | Shared map cleanup at consensus server +0x108

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis. Follow the formerly opaque owner in
[consensus task drop](../RE-001-node115-consensus-task-drop/) through
the last strong and weak releases. [Records](records.json) hold the raw
object and ELF bytes, exclusive FDE ends, controls, frame comparisons
and caller edges. See [replay output](offline.log).

## Observations

* In 0x2afa140 the poll requests 0x38 bytes at 0x2afa1c0, stores the
  result at +0x108 at 0x2afa1ff and increments its count at 0x2afa4b3.
  On cleanup 0x2afa305 decrements through that field, passing the field
  address to slot 0x64e6f38 when the count reaches zero. The same slot
  occurs twice in the enclosing task destructor 0x2a998b0. The pinned
  FDE reference scan finds 19 calls and two tail jumps across eight
  consensus bodies. The other six are 0x29f7280, 0x29f7780, 0x2aa96b0,
  0x2aac510, 0x2af8be0 and 0x2af9c10. Seven callers remain untested.
* This slot is the only RELATIVE pointer to [0x5a8df90,0x5a8e08b).
  The body loads through rdi, checks negation overflow on the word
  at +0x18, scales capacity by 32 on one path and calls 0x51dcbd0
  at 0x5a8e026 on the other. Normal and unwind paths decrement +8
  and can free 0x38 bytes through 0x64df4a0. The iterator at
  [0x51dcbd0,0x51dcf7a) has 286 direct incoming edges in that scan.
  It was already registered as rust-alloc. Compare the independent
  [concise cleanup](../RE-008-node115-concise-cleanup/) caller.
* The 251-byte Arc body is unique among 119 equal-length FDEs under
  the five-field mask. The 938-byte iterator has three hits among
  243. The other two at 0x2445350 and 0x3905690 resolve their location
  fields to different addresses. Only 0x51dcbd0 binds to 0x64a36e8
  and 0x64a37a8, navigate.rs at (600,48) and (198,39). This distinction
  identifies the linked copy without claiming different semantics.

## Inference and limits

The probe uses Arc around an opaque word and the existing L1Map model
with a 20-byte key and u64 value. This accounts for the VecDeque and
BTreeMap paths. Equivalent layouts remain possible. The cleanup cannot
recover key semantics, synchronization policy or promotion threshold.
Count the two bodies as shared alloc dependencies. Neither enters the
10,075 first-party review intervals from the task packet. No gate,
registry or full denominator changes.

The four-unit build retains a wider map as a second instantiation
and uses v0 symbols. Its Arc has 235/251 raw bytes equal, all 231
fixed bytes and all five destinations, matching fixed FDE and 16 LSDA
bytes. Its own iterator differs at 769 non-field bytes. The three-unit
build has a 906/938 raw and 906/906 fixed iterator match, eight bound
destinations and 20 LSDA bytes. The object FDE is four trailing zeros
longer with a different length word. Its Arc takes the allocation
pointer directly and differs at offsets 10, 11 and 14. The two results
are separate comparisons. A joint build, full unwind including CIE,
allocator and panic helper implementations and complete poll remain open.

Only four-byte PC32, GOTPCREL and PLT32 displacement fields from the
respective objects are masked. Replay checks symbols, destinations,
RELATIVE slots, resume PLT, both source and target location payloads,
every single-byte low-bit mutation, truncation, extension and swapped
destinations. Frame handling uses the task packet's reader.

## Reproduce

From repository root on Linux x86-64 with rustc 1.95.0, Python 3.12,
pyelftools 0.33 and Capstone 5.0.7. Run the task packet first for
the xref cache, locked reader dependencies and both members.tsv lists.

```sh
set -eu
p=research/work-items/RE-001-node115-consensus-local-map
for x in a b; do
    d=work/counter-$x
    bash "$p/build.sh" "$d/local" "$d/deps"
    python3 -B "$p/compare_map.py" "$d/local" "$d/server/members.tsv" >"$d/local/run.log"
    diff -u "$p/offline.log" "$d/local/run.log"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Append `--write` to the comparison command to regenerate records.json.
