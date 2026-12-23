# RE-011 · EVM address queries 0x5480650, 0x5480200 and storage readers 0x43c89a0, 0x434cff0, 0x434d160

- Component evm (#3918). Linux x86-64 node #115, SHA-256
  `a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`. ELF virtual addresses, exclusive ends.
- Claim status: the byte comparison is an observation. Type, field and mode names are inferences.
- Static analysis only. The captured binary is never executed. The unit tests run independent Rust on synthetic values.

## Result

| Function | FDE | Bytes | Raw equal | Fields |
|---|---|---:|---:|---:|
| one-address query | 0x5480650..0x548094c | 764 | 726 | 10 |
| two-address query | 0x5480200..0x5480641 | 1089 | 1048 | 11 |
| `storage_ref` | 0x43c89a0..0x43c8b17 | 375 | 359 | 4 |
| `storage` | 0x434cff0..0x434d155 | 357 | 345 | 3 |
| `storage`, slot zero | 0x434d160..0x434d2b2 | 338 | 326 | 3 |

All bytes outside the compiler's own relocation fields are equal. No other FDE of the same size has any of these bodies.

## Evidence

**Queries.** 0x55ffc90 and 0x5600b00 are the only callers. They pass one 20-byte item at 0x5600168 and 0x5600fd8
and a pair at 0x5600234 and 0x56010a4. Both queries use four 20-byte constants at 0x929a78, 0x929a8c, 0x929aa0
and 0x929ab4. Modes below two compare an address with itself, mode two uses the first and third constants, the last
mode the second and fourth. The second check applies to the address returned by 0x547e630. A failed check or a
missing result returns None. Each item is then projected through 0x5ace330 with a record of four references (returned
address, context, input address, mode). All projections run before any of them is tested, and the results are
collected through `Option<Vec<_>>` into a fixed array.

**Readers.** The three functions are reached through GOT slots 0x64e7060, 0x64e6cc8 and 0x64e7d00 (4, 5 and 3 call
sites). Each reads the account table at state+32 through 0x3d48970. Only a present account leads to the slot table at
state+0x1230 through 0x3d48700. Its key holds the 32-byte slot first and the 20-byte address at +32. An absent account,
an absent slot and every read error give the zero word. One Rust source with two exports reproduces all three: the
borrowed-key form, the by-value form and its zero-slot specialization.

## Implementation and comparison

- [probe.rs](probe.rs) holds both queries, [engine.rs](engine.rs) the table boundary and [read.rs](read.rs) the readers.
  Callees 0x547e630, 0x5ace330, 0x3d48970 and 0x3d48700 are opaque external calls here and get no credit.
- [build.sh](build.sh): rustc 1.95.0 (59807616e), edition 2024, opt-level 3, overflow checks, ThinLTO, 16 codegen
  units, jemalloc 0.6.0 and anyhow 1.0.86 from the locked rate-reload harness. Two builds give identical bodies.
- [census.py](census.py) resolves each relocation field from the target. Calls must land on one function start (or the
  import of the same name) per symbol, GOT fields on a relocated slot, and read-only data must be equal byte for byte. The
  four address constants are compared this way. The two `SpecFromIter` collectors resolve to 0x5b7b0e0 and 0x5b883e0,
  which the option-array-collect registrations already cover as `rust-alloc`.
- Controls: the check fails for a target shifted by one byte either way and for a single flipped bit outside the fields.
  Declaring the key as address then slot under `repr(C)` with the same offsets changes 38, 44 and 29 bytes in the readers.
  Borrowing the projection environment instead of moving it gives a 774-byte one-address query.

## Limits

Mode names, the context type, the meaning of the four constants and the concrete error type are unresolved. Unwind tables,
the four opaque callees and final placement are outside this packet. No gate change.
The related head check 0x38bee80 (660 bytes) is not claimed: with default compiler settings the closest source gives 655
bytes, and the 660-byte form was only reached with a non-default LLVM tail-duplication threshold.

## Reproduce

```sh
make fde-index
p=research/work-items/RE-011-node115-evm-queries-and-readers
bash "$p/build.sh" work/evm-queries-readers
python3 -B "$p/census.py" --write work/evm-queries-readers   # regenerate from the objects
python3 -B "$p/census.py"                                    # recheck the stored bodies
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

Next: 0x5ace330 (984 bytes), the projection behind both queries.
