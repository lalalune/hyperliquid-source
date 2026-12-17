# RE-005 #3912 · SubAccountTransfer in indented JSON

Component `action-wire`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 2acb57a970. One complete payload window. No helper or twin credit,
no gate change.

## Evidence

All addresses are ELF VAs. The block at 0x36b09de in the 0x36aef70
dispatcher adds eight to the payload pointer and calls 0x46d5bf0 at
0x36b0a3d. FDE 0xef5ea4 covers [0x46d5bf0, 0x46d6060). Both dispatchers
supply Action, SubAccountTransfer, type and subAccountTransfer. census.json
records both raw caller blocks, helper and data references, CFI and hashes.

The call at +40 passes SubAccountTransferAction and a count of three.
The calls to 0x4713ba0 pass subAccountUser, isDeposit and usd in order.
The first write zeroes 42 bytes and passes capacity 42 and input length
20 to 0x3ee7590 at +217. It tests RAX and branches on error at +222.
The byte at +28 in the payload loads at +236 in the code. At +319,
40 f6 c5 01 74 25 tests bit zero and skips the true write when clear.
The usd load takes the first eight bytes of the payload before the key
call and passes the word to the decimal formatter at 0x46ef580.

## Implementation and comparison

The Rust projection uses the fixed address from pretty-address and the
flag conversion from pretty-hip3. It converts bit zero before serializing
the flag. Whole-byte conversion agrees on 0 and 1 and differs on 2.
No validity claim for malformed flag bytes. The address type, source
wrappers, signedness and field semantics remain inferences. Other variants
supply compilation context. profile.py specializes borrowed writers in a
temporary serde_json 1.0.154 copy. The build uses the locked RE-010
rmp0814 dependencies, Rust 1.95.0, optimization level 3, overflow checks,
two codegen units and ThinLTO.

Two builds reproduce the same object excerpt and records. Raw agreement
is 1,033 of 1,136 bytes. Both object and linked body match at all 1,028
positions outside 27 four-byte PC32, PLT32 and GOTPCREL operands with
addend -4. CIE and CFI match without LSDA. The whole-byte control also
has 1,136 bytes but emits 40 84 ed 74 25 at +319. Replay rejects truncation,
flips one bit per byte and requires a changed destination for each masked
flip. The memcpy GLOB_DAT slot at 0x64df508 is used directly for the
number and via RBP at +696. No vtable dispatch identified here.

## Limits

The compiled address wrapper is a five-byte tail jump to a 311-byte
serialize_raw. The node's callee is 260 bytes. census.json records the
jump bytes, destination symbol and hash. The tagged struct differs
at +94 through +108. The key and reserve helpers differ in size
(522/520 and 127/142). The digits helper has the same 200 decimal-pair
bytes and uses an equivalent unsigned bound, at least 21 versus greater
than 20. Syntax and panic match outside relocations. Exception data,
paths, nested calls and linked placement remain open. Next compare the
42-byte address encoding path directly against 0x3ee7590.

## Reproduce

At the checkout root with locked dependencies cached and fresh output
directories run the commands below. The logged runs reused separate Cargo
dependency directories via CARGO_TARGET_DIR. Each recompiles the driver
and serde_json. The comparison uses the tagged-order-arms ELF reader.
No captured or rebuilt executable runs.

```sh
d=research/work-items/RE-005-i3912-pretty-sub-transfer
bash "$d/build.sh" work/sub18m
bash "$d/build.sh" work/sub18n
python3 -B "$d/census.py" --builds work/sub18m work/sub18n
python3 -B "$d/census.py"
(cd "$d" && sha256sum -c MANIFEST.sha256)
```

Use --write on the dual comparison to regenerate the records. Initial
registration uses `python3 -B "$d/register.py"` and `make catalogue`.
