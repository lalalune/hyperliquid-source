# RE-006 #3915 • What does TwapTracker write for a running heap element?

Linux x86-64 node #115, ELF VAs, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static Orderbook result at base 011c01c8e1. [heap.rs](heap.rs) adds
an independently authored model to the repository MIT [TWAP probe](../RE-006-node115-orderbook-twap-writers/harness/).
It uses that probe's manifest and lockfile and the [Time adapter](../RE-006-i3915-twap-time/time.rs).
[heap.py](heap.py) adapts the earlier state comparison for this model.

## Observations and ownership

[Tracker](../RE-006-i3915-tracker-link/) binds the first field running_heap
to sequence collectors 0x52de380 and 0x527c270. The former calls
0x5a0f9e0 at +0xc8, +0xf9 and +0x1fd and 0x5a0fb90 at +0x22b. The latter
calls 0x5a0fb90 at all four sites. The owner inventory had only caller
leads for rmp_serde. Both callees implement the same domain-specific
three-field serialization, including orderbook names, time and address
handling. These facts support orderbook ownership for these two FDEs.
The generic collectors remain outside the claim.

| Wire key | Borrowed writer evidence | Inference |
|---|---|---|
| next_slice_time | 0x5a0fa56 loads 0x93a775, 0x5a0fa74 forms r15+8, 0x5a0fa8a calls 0x52fd6d0 | Time newtype |
| user | 0x5a0faa5 loads 0x459fa4, 0x5a0fac3 forms r15+0x14, 0x5a0fae8 calls through 0x64e4d08 with 20 input and 42 output bytes | hex address |
| twap_id | 0x5a0fb06 loads 0x93a784, 0x5a0fb20 reads the first qword for 0x57d00b0 | u64 newtype |

The name RunningSlice is inferred. This model reconstructs the element
serializer only. The earlier tracker harness used an opaque heap element. Both target
collectors scale rdx by 8 then 5 at +0x21 and +0x29. At +0x10c and
+0x253 they add 0x28 to r12 and r14 respectively. These independent
40-byte strides support the layout of 8 bytes for the ID, 12 for the
time and 20 for the user. The replay checks all eight instructions. The borrowed
writer selects map or array of length three at 0x5a0fa00 and checks the
flag at +0xb before each field name. The owned form uses +0x1b and stores
the key bytes inline. The Rust layout places the ID first while serde visits
the time first. A plain u64 field yielded 426 and 789 bytes, with the ID
loaded before the final name test. Deriving Serialize for TwapId yields
the observed 423 and 777, with the ID load after that test. To reproduce
the failed variant change the field type to u64 and omit the TwapId
declaration in a scratch copy of the probe.

## Comparison

[offline.log](offline.log) records half-open FDEs, hashes, outside
callee witnesses and full placed frame bytes. [windows.json](windows.json)
records each object RELA and its destination, unplaced comparisons and
unwind records. Two builds reproduce 1,102/1,200 bytes before placement
and 1,200/1,200 after 25 RELAs. The log uses hex offset / decimal type /
hex destination. Types 2, 4 and 9 use signed 32-bit S+A-P and A=-4.
No masks remain. The object merges user and Time into one section with
symbol offsets 0 and 4. The target uses distinct pools. The time calls
come from outside witnesses 0x549b410 and 0x549b950. The hex GOT slot
has a RELATIVE entry for 0x2eabb50. This target-assisted comparison
does not copy operand values from either subject. The adapter remains
189 bytes versus 172 in #115. Its code, the other helpers, whole data
pools, vtables and end-to-end behavior are unresolved.

Both FDEs match all 144 bytes after placing the CIE distance and PC.
The shared 24-byte zR CIE is checked and carries no additional window
credit. No LSDA. The 39 controls reject operand changes, body edits,
truncation, dropped RELAs and altered CIE distance, PC, extent or CFI.
No gate change. Next compare the heap collectors with the recovered
element layout and check their error branches.

## Reproduce

Linux x86-64 from repository root with Python 3.12.3, Capstone 5.0.7
and pyelftools 0.33. The script compiles twice with cargo +1.95.0 rustc
-j4 --release --offline --locked --bin named, -Cmetadata=twap,
save-temps, ThinLTO, 16 CGUs, overflow checks and opt-level 3.
No target or compiled probe runs. Add --write to regenerate the binary
evidence and register via the existing orderbook FDE register.py, then
run make catalogue.

```sh
d=research/work-items/RE-006-i3915-heap-slice
python3 "$d/heap.py" >work/heap.log
diff -u "$d/offline.log" work/heap.log
(cd "$d" && sha256sum -c MANIFEST.sha256)
make verify catalogue-check
```
