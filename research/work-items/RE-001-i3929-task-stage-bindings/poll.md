# The remaining five-byte poll adapter

Foundation, Linux x86-64 node #115, ELF virtual addresses. Input SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference tree `e558ef9e57044b574eaedf34351c5647cdc0fb97`.

The [earlier forwarding census](../RE-002-node115-abci-poll-forward-thunks/)
rejected the range `[0x1715970,0x1715975)` because the destination did
not yet have a compiled comparison. Two existing comparisons now identify
both code pointers involved in the table, with distinct limits.

* The table at `0x640e108` has an R_X86_64_RELATIVE entry for
  [Map drop glue](../RE-001-i3906-foundation-relocations-wave5/) at
  `0x1733280`. The next two words are size 40 and alignment 8.
  The method at `0x640e120` is the only RELATIVE slot holding `0x1715970`.
* The five-byte function at that address jumps to `0x16d79c0`.
  The [unit sweep](../RE-002-i3922-tls-harness-unit-sweep/) binds that
  entry to the futures-util Map poll method. The checker verifies the
  previously archived drop and poll comparisons, including all 175 and
  279 bytes outside their respective compiler relocation fields. Neither
  entry adds new coverage here.

## Independent object

[poll.rs](poll.rs) compiles two dynamic futures with the same 40/8
header. The outer method projects a pin and calls the inner method.
In the ET_REL file, two R_X86_64_64 relocations at outer table offsets
0 and 24 name the outer destructor and outer poll. A second table
points to the same inner poll symbol as the outer code relocation.
Removing that second use produces `48 8b 36 e9 00 00 00 00`, with an
additional load before the jump. The two positive builds are identical.

The original symbol in [poll-raw.bin](poll-raw.bin) has one raw match
out of five bytes. The only field is R_X86_64_PLT32 at +1 with addend
−4. Assign the existing poll entry to this inner symbol. Subtracting
`0x1715971` from `0x16d79c0 - 4` gives the four bytes `4b 20 fc ff`.
The [placed body](poll-placed.bin) then agrees in all five bytes. The
input is the compiler symbol and a binding, with no copied target operand.
The binding uses the observed destination. It does not predict link order.

FDE `0xcc96dc` agrees in range, CIE, CFA bytes and lack of LSDA.
The [replay](poll.py) checks all five single-bit changes and rejects
two alternative bindings. The comparison is confined to the forwarding
method. It leaves the original types, payload, inner implementation
and runtime behavior open. Next check the allocation that publishes
this particular table.

## Reproduce

From the repository root, with Python 3.14.5 and rustc 1.95.0
(x86_64-unknown-linux-gnu target, tested on macOS arm64), set `p` to
the directory containing this file. The checker uses only object emission
and reads the ELF as data. It executes neither captured nor rebuilt code.

```sh
python3 -B "$p/poll.py" | diff -u "$p/poll.log" -
```
