# RE-006 #3915 · Priority deque and key encoders in the 0x4494a20 call chain

Orderbook, Linux x86-64 node #115, original ELF VAs. Target
artifacts/node/115/hl-node SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Source base b39d22e8cb60f31aefa874633bb41999dfe79cb2. Static only.
Can the caller of the priority-key writer be recovered with the
existing Rust trading-state types, including its time field?

## Evidence

The registered deque iterator folds at 0x450b260 and 0x450bff0 step by
32 at +0x43 and +0x93. Six and two reachable calls respectively lead
to 0x4496990. Both use two spans. The tuple serializer at 0x41bb380
also calls 0x4494a20 at +0xc6 (instruction boundary only on that path).

* 0x4496990..0x4496b6a selects the two-element MessagePack map or
  array header through the byte at serializer +0x1b. On the named
  path it emits t (+0x6e) and k (+0xd7). It takes the address of
  input +16 at +0x43 and calls 0x41b0e20 at +0x9d. On success it
  passes the original input to 0x4494a20 at +0xeb. Both error
  branches at +0xa6 and +0xf4 go to +0xfb.
* 0x4494a20..0x4494bee emits r (+0x68) then o (+0xc5) on the named
  path. The loads at +0x7d and +0xd0 read 32 bits at +8 and 64 bits
  at +0. Calls at +0x87 and +0xd9 write unsigned integers. Each
  function has five direct vector reserve calls. All instructions
  in both extents are structurally reachable, assuming calls return.

Interpretation as PriorityDequeEntry and PriorityKey comes from the
[trading-state reconstruction](../RE-002-node115-trading-state-encoders/README.md),
including its target-derived field names. The wire order differs from
the field offsets. Comparison establishes neither the exact original
Rust declarations nor uniqueness of the timestamp wrapper.

## Rebuild and comparison

Reuse the locked MIT trading-state harness in a temporary directory
under work/. The two relative references to neighbouring work items
are redirected to the same packages. The only Rust change is to use
InnerTime in place of Time for PriorityDequeEntry.t. InnerTime already
wraps chrono::NaiveDateTime as a serde newtype. Keeping the additional
outer newtype emits a 481-byte writer calling serialize_newtype_struct.
With one wrapper rustc emits the 474-byte writer calling collect_str.
Two independent fresh builds produce identical selected object records.

| FDE | Unplaced equal | PLT32 fields | Placed equal |
| --- | ---: | ---: | ---: |
| 0x4494a20 | 434/462 | 7 | 462/462 |
| 0x4496990 | 446/474 | 7 | 474/474 |

[windows.json](windows.json) includes the original harness hashes,
object bytes, symbols, relocations, frames and helper comparisons.
[offline.log](offline.log) records every binding and differing offset.
[bodies.bin](bodies.bin) contains the two placed functions in table
order. Both row specializations give the same result. Count the row
once. The exact-copy shard already covers 0x4494a20 via 0x23ff710
(d1027405f6). Retain the placed key for independent confirmation.
Register only 0x4496990. No masks. The CIE, FDE extent and CFI agree, excluding
frame references checked separately on the target. Neither has an LSDA.

Destinations for the compiler's call symbols are **target-derived**.
The nested key symbol matches the compiled key. The other three targets
have registered comparisons. The verifier places S+A-P at each compiler
relocation and checks every text byte. The 337-byte collect_str helper
(two aliases) and 142-byte reserve helper match outside 44 and 12
relocation bytes respectively. The harness write_uint is 926 bytes
versus 901 at 0x3d51450. Its registered rmp comparison is independent.
This leaves a same-build helper mismatch and unresolved indirect calls,
data and vtables under collect_str. No claim for whole-program identity,
ordering semantics, runtime behavior or acceptance gates.

## Reproduce

Linux x86-64, Python 3.12, Capstone 5.0.7, pyelftools 0.33, Cargo and
rustc 1.95.0. From the root with work/ available, the verifier runs
locked offline release builds for x86_64-unknown-linux-gnu, two Cargo
jobs, ThinLTO, overflow checks, 16 codegen units and saved temporaries.
It never executes the resulting binaries or the capture.

```sh
p=research/work-items/RE-006-priority-4494a20
python3 -B "$p/verify.py" --rebuild >work/priority-rebuild.log
cmp work/priority-rebuild.log "$p/offline.log"
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Initial generation uses --write. Use --register to replay registration.
Controls reject truncation, changed header, key bytes, field offsets,
each relocation, CFI and substitution of the 0x23ff710 twin. Next
compare write_uint with the target's registered compiler partition and
resolve the timestamp formatting dispatch behind 0x41b0e20.
