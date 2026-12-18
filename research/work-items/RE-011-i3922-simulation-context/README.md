# RE-011 #3922 · What does the simulation context own at disposal?

Component evm-rpc. Linux x86-64 node #115, artifacts/node/115/hl-node,
SHA-256 `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3dc4885888. MIT. Static dependency comparison. No gate change.

## Evidence

- Change types: non-ui
- Proof of change: [records.json](records.json) gives complete FDEs, raw differences, masks, observed bindings, unwind and caller records. [context.bin](context.bin) holds the unplaced compiler body.
- Test results: Two builds agree for the context and five previously registered helpers. The checker rejects a short FDE, changed opcode, each deleted field, each redirected reference and two source variants.
- Runtime logs: [offline.log](offline.log). No executable linked or run.

## Reproduce

Linux x86-64, rustc 1.95.0 (59807616e), Python 3.12.3, Capstone 5.0.7,
pyelftools 0.33 and GNU binutils 2.42. From repository root with work/
available. No external crates or network.

```sh
set -e
d=research/work-items/RE-011-i3922-simulation-context
(cd "$d" && sha256sum -c MANIFEST.sha256)
python3 -B "$d/rebuild.py" >work/cache.log
cmp "$d/offline.log" work/cache.log
for p in 29f4eb0:29f5225 2a07040:2a098a7 2a098b0:2a0acb9; do
    objdump -d -Mintel --start-address=0x${p%:*} --stop-address=0x${p#*:} artifacts/node/115/hl-node
done
```

[rebuild.py](rebuild.py) combines [context.rs](context.rs), the allocator
boundary from [task stages](../RE-011-i3922-task-stages/stage.rs) and
the log, code and info models from [call result](../RE-011-i3922-call-result/output.rs).
The compiler uses an rlib object, one codegen unit, overflow checks,
-O, v0 symbols, inline threshold 350 and cold threshold 60. The movable
configuration removes the log model's PhantomPinned field. Use --write
to regenerate the records and compiler body and --register for the
evm-rpc shard upsert.

## Observations

All coordinates are ELF VAs with exclusive ends. The
[earlier lifetime trace](../RE-011-node115-eth-call-context-lifetime/)
connects the context at rsp+0x378 to the eth_call adapter. The
[constructor comparison](../RE-001-node115-revm-cache-default/) identifies
0x5be62f0 as revm-database 41.0.0 Cache::default. The checker verifies
that 0x2a0730e and 0x2a098fc call that constructor via slot 0x64e6f58
with output pointers rsp+0x968 and rsp+0x378 respectively. Both
simulation adapters use 0x29f4eb0..0x29f5225. Decoding each entire
caller FDE gives seven direct calls. The last call in each row is in
cleanup code with a second-unwind pad calling 0x1680cab.

| Adapter | rsp + | Direct calls | Ordinary pad | Second unwind |
| --- | --- | --- | --- | --- |
| 0x2a098b0 | 0x378 | 0x2a0a92d, 0x2a0ac72 | 0x2a0ab55 | 0x2a0acad |
| 0x2a07040 | 0x968 | 0x2a074d2, 0x2a07887, 0x2a087f6, 0x2a09369, 0x2a097f9 | 0x2a097bf | 0x2a098a1 |

The destructor processes the fields in this order.

1. Table at +0x18, mask +0x20, count +0x30. The backward step for
   16 buckets is 0xa00 bytes. Each 160-byte entry has a nullable
   reference at +136 and another table at +24 with 64-byte buckets.
2. Table at +0x40, mask +0x48, count +0x58. The 0x280-byte step
   gives 40-byte entries with an unconditional reference at +32.
   Both reference paths use slot 0x64e4fa8 to 0x5bde820 on last release.
3. Vector at +0. Each 80-byte element has a vector of 32-byte
   elements and a release call through methods offset +32.
4. Table at +0x68, mask +0x70, 64-byte entries. The release size
   arithmetic is 65 times the mask plus 81 bytes, as for the inner table.

## Comparison and limits

The Rust model uses three HashMaps and a log vector. Seed occupies a
word and does not implement hashing. The drop order and layouts constrain
these hypotheses without proving original Rust types or field names.
With PhantomPinned the context compiles to 873 bytes. An additional word
in Overlay preserves 885 bytes but changes byte 27 outside the fields.

FDE 0x1167f8c uses CIE 0x103d604 and LSDA 0x24db20. The CFA program
and all seven exception rows agree. There is one relocation-qualified
body, zero raw-equal and zero unmatched in the new single-FDE scope.
818/885 bytes agree raw and 817/817 outside 17 four-byte PLT32 or
GOTPCREL fields with addend -4. Placement is target-informed. The
checker binds each field to its symbol and reference, including
_Unwind_Resume through the PLT. The five witnesses have matching frame
programs and matching exception bytes where present.

| Witness | Role | Raw / bytes |
| --- | --- | --- |
| 0x29e7c10 | inner or last table | 43 / 47 |
| 0x29e86a0 | reference table | 255 / 263 |
| 0x29f0d70 | log vector | 215 / 239 |
| 0x2309a30 | log | 53 / 57 |
| 0x5bde820 | last strong code reference, including Once panic data | 235 / 273 |

No new credit for these witnesses. The dynamic bytes release method,
allocator implementation, complete adapter bodies, exact dependency revisions
and whole-image placement remain open. The result establishes disposal
structure only. It cannot establish absence of persistent writes. Next
compare the preparation step at 0x2a2ffe0 that receives this context.
