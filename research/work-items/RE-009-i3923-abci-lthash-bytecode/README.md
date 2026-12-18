# RE-009 #3923 · Bytecode replacement at 0x3c28a90

ABCI, Linux x86-64 node #115 SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 7c4ad126a6 with the [account update](../RE-009-i3923-abci-lthash-entry-link/).
Can the [checkpoint bytecode comparison](../RE-011-node115-contract-checkpoint-code/)
and [read tags](../RE-011-node115-code-read-tags/) reproduce the full
caller, including old-reference cleanup and both counter updates?

## Reproduce

From the repository root on Linux x86-64 with Python 3.12,
pyelftools 0.33, Capstone 5.0.7 and Rust 1.95.0. No Cargo dependencies,
network access or target execution. [byte_update.py](byte_update.py) stages
[layout.rs](layout.rs) in a fresh temporary directory under work,
builds it as an rlib and adds [code.rs](code.rs) to the same MIT
deletion probe and counter expression as the [slot replacement](../RE-009-i3923-abci-lthash-update/).
[offline.log](offline.log) records the exact compiler arguments.
Initial registration used `--register`.

```sh
b=research/work-items/RE-009-i3923-abci-lthash-bytecode
python3 -B "$b/byte_update.py" >work/bytecode-update.log
diff -u "$b/offline.log" work/bytecode-update.log
(cd "$b" && sha256sum -c MANIFEST.sha256)
objdump -d -Mintel --start-address=0x3c28a90 --stop-address=0x3c28d79 artifacts/node/115/hl-node
```

## Observations

* ELF VAs. Calls at 0x38c2c57 and 0x434d598 reach the full FDE
  [0x3c28a90,0x3c28d79). The read at 0x3c28acc reaches 0x3d48830.
  Tag five and a nonzero pointer lead to the bounds checks. Each
  logical length at +0x50 must fit its backing length at +0x40.
  The two +0x38 pointers reach bcmp via 0x64df9f8 only on equal
  lengths. Equality branches to 0x3c28d24 and skips the store.
* A changed row calls 0x3c29210 and 0x36c6100 for the old contribution
  at 0x3c28b43 and 0x3c28b81. The subtract loop begins at 0x3c28b90.
  The missing case and cleaned-up errors join at 0x3c28c34. One error
  variant calls [rax] at 0x3c28c32. The new contribution uses the
  same two helpers at 0x3c28c42 and 0x3c28c86, including both carry
  selects for the byte counter. The store calls 0x3d48af0 at 0x3c28d10.
* Three locked decrements at 0x3c28bf3, 0x3c28d24 and 0x3c28d5a
  cover changed, unchanged and unwind paths. All three slow calls
  use 0x64e4fa8, resolving to [0x5bde820](../RE-002-node115-tokio-revm-bytecode-arc/).
  The model moves the old Arc out of the read result. The encoder
  boundary accepts a raw pointer so the compiler reloads the handle
  after expansion. This models aliasing and does not establish the
  original source signature. Other fields are opaque layout stand-ins.

## Comparison and limits

Two identical compiler objects. [body.bin](body.bin) gives 691/745 raw
and 685/685 outside the fifteen four-byte RELA fields with addend -4.
[result.json](result.json) records the fields, symbols and resolved
targets. Each displacement edit survives masking and fails the operand
check. Ten instruction edits, truncation and extension fail. Borrowing
the old value inside the result instead produces 708 bytes. The CIE
agrees outside its personality field, bound separately to 0x5cad7b0.
The FDE range and CFI agree excluding framing, CIE and initial PC
displacements, LSDA displacement and trailing zero padding. The 48
exception table bytes match.

The bounds panic Location at 0x6478270 is
`z_vendor/revm-bytecode/src/bytecode/mod.rs:342:25` by suffix.
The compiled Location is `layout.rs:14:22`. This data mismatch remains.
The rlib models the Arc interface only. One ABCI window under the same
allocation as the two adjacent LtHash updates. No gate change.

## Linked comparison

[link.py](link.py) extends the [account and slot link](../RE-009-i3923-abci-lthash-entry-link/)
with the same code update, renaming the export to change_code and
replacing the encoder forwarder with concatenation of the 32-byte key
and the original unpadded slice. Taking the encoder address preserves
its return ABI. This uses the account packet's cached Cargo.lock inputs
and exact offline profile. The two links leave DB and allocator calls
unresolved and are never executed.

```sh
b=research/work-items/RE-009-i3923-abci-lthash-bytecode
python3 -B "$b/link.py" >work/linked-code.log
diff -u "$b/link.log" work/linked-code.log
```

The two builds agree on [link.json](link.json), initially saved with
`--record`. [link.log](link.log) has the commands, all 17 full FDE
comparisons and all 32 checked calls. The caller retains the exact
registered object bytes. Its two encoder calls reach a single matching
351-byte definition for 0x3c29210. Both expansion calls reach the same
398-byte body for 0x36c6100 as the slot and account paths. The new
encoder also reaches the matching concat and pair cleanup. All 32
displacement edits fail. No duplicate window credit.

Of the 32 edges, 29 join matching bodies. The three slow cleanup
calls agree on the destination within each ELF but the compiled
destructor is only 30 bytes versus 273 at 0x5bde820. The simple rlib
lacks the real managed fields. Next use the licensed Bytecode input
from the [RE-002 Arc comparison](../RE-002-node115-tokio-revm-bytecode-arc/)
and check whether that recovers the called destructor without changing
this caller. DB internals, dynamic error cleanup, full data and unwind
placement and whole-node identity remain open.
