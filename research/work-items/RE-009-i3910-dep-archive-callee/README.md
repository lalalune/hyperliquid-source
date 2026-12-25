# RE-009 · #3910 · Archive transaction wire conversion

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static analysis only. Neither node nor probe images were executed.

## Observation and ownership

The [archive collector](../RE-009-i3910-value-drops/README.md) at
`0x176ef00` increments the input by 304 and the output by 336 bytes. Its
`ff 15` at `0x176efe3` selects GOT slot `0x64e22b8`. The unique
R_X86_64_RELATIVE addend leads to the complete 5,588-byte FDE
`[0x176d6c0,0x176ec94)`. The verifier starts with that disjoint machine
instruction. It checks the older collector packet only after prediction,
since that packet also inspected this callee.

The inferred owner is **EVM, RE-011 #3918**. The source is a conversion
of a first-party transaction wire type into the Alloy envelope. The five
arms, signature at +224, payload copies, hash initialization, EIP-7702
[authorization converter](../RE-011-node115-evm-auth-list-node-176ed40/README.md)
and cleanup routines connect it to the registered
[reverse conversion](../RE-011-node115-evm-signed-wire-176a1f0/README.md).
The archive collector keeps its existing Rust allocation attribution under
Storage. The callee and its four data records earn no Storage byte credit.

## Rebuild

[prepare.py](prepare.py) checks and stages the MIT
[earlier model](../RE-011-node115-evm-wire-tx-signed-176d6c0/harness/uses/src/lib.rs).
It uses the existing jem_abi harness, which supplies prefixed allocator
symbols backed by libc. This tests call ABI only. [Cargo.lock](Cargo.lock)
pins alloy-consensus and alloy-eips 2.1.1 and alloy-primitives 1.7.3.
The earlier experiment used alloy-eips 2.9.0. Under the new lock its
unmodified conversion still produces 5,781 bytes. No original experiment
is overwritten.

Alloy's `src/signed.rs` lines 36–47 and 130–146 implement uninitialized
and populated hash cells, hash access and extraction. In
`src/transaction/envelope.rs` lines 510–540, `From<Signed<T>>` extracts
the parts and rebuilds each variant with `Signed::new_unchecked`. This
accounts for two separate sets of five cold initialization calls. Wire type
names and original source spelling remain inferences.

The successful Rust variant removes the local inline hint on
`From<TxEip7702Wire>` and moves both owned values with
`let TxEip7702Wire { access_list, input, .. } = t;` before collecting
authorizations. Moving only the input produces the same length but 75
wrong non-field bytes between +0x390 and +0x3df. The inputs contain no
target code bytes or inline assembly.

| Rust 1.95.0 ThinLTO build | Bytes | Instructions | Calls | Object raw equal | Linked raw equal | Outside 72 RELAs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Same-lock baseline | 5,781 | 938 | 65 | Different extent | Different extent | Different extent |
| Input only | 5,588 | 927 | 65 | 5,227 | 5,265 | 5,225 / 5,300 |
| Both owned values | 5,588 | 927 | 65 | 5,302 | 5,340 | 5,300 / 5,300 |

The probe uses 16 codegen units for the `uses` package, overflow checks,
ThinLTO and a final import instruction limit of 100. [capture.py](capture.py)
reads the post-LTO objects and the linked, symbol-bearing executable.
[build.json](build.json) preserves all three object and linked bodies,
actual ELF relocations, the selected compiler tables, helper templates and
callback pairs. Two builds in separate directories produced identical
captures. Linked addresses depend on the recorded toolchain and environment.

## Prediction and open fields

[placement.py](placement.py) removes the body, its FDE, header row, LSDA
and jump table from the evidence view. It drops the corresponding decoded
FDE and replays once with zero fill and once with 0xcc. Both runs produce
identical fields, data and witness records. [edges.tsv](edges.tsv) lists
all operand-bearing instructions after the comparison.

- The placed inverse conversion supplies typed destinations for five signed
  drops and the hash initializers. Each compiled hash callback pair loads a
  signature at the same offset as the corresponding cold memcpy length.
  The verifier checks both callback bodies outside their own object fields,
  both dynamic vtable slots and the surrounding 40 bytes for each initializer.
- The 435-byte authorization helper has one full-FDE template match.
  Signed EIP-4844 and EIP-7702 cleanup call their plain payload drops directly.
  The other plain EIP-1559 and EIP-2930 drops and the AccessList drop have
  11, 11 and 31 matching templates respectively. In each set only one lacks
  external E8/E9 branches, RIP-relative LEA encodings and RELATIVE references
  after censorship. Every rejected copy also has a decoded external call or
  jump. This distinguishes `0x1768c50` from the nearer `0x176c000` used by
  two other conversions. This is a linker-copy inference, with indirect
  calls outside that search still possible.
- The inverse's 28 fields are independently replayed. Its disjoint references
  distinguish one of 36 copies of the Once diagnostic, the file and source
  coordinates, and the two panic slots. The dynamic import and PLT records
  bind memcpy and _Unwind_Resume.

[placed.bin](placed.bin) predicts 67 of the 72 four-byte fields.
**5,568 of 5,588 raw bytes match.** The five remaining PLT32 operands
are zero, preserving the compiler placeholders. The following values are
observations, recorded after placement.

| Offset | Observed setter |
| ---: | ---: |
| +0x1336 | 0x176d295 |
| +0x134d | 0x176d2de |
| +0x1364 | 0x176d24c |
| +0x137b | 0x176d096 |
| +0x1392 | 0x176d04d |

All five have the same 73-byte initializer template, no disjoint direct
callers, distinct vtables and identical method addresses `0x176d380` and
`0x176ce80`. Function and table order in the probe both fail to reproduce
the order of the independently identified hash variants. All 120 setter
bijections give distinct complete bodies and one identical erased body.
The permutation test receives no target digest or measured bytes.
The separate observation check rejects a duplicated destination that
passes ordinary masking. Exact alias placement remains open.

## Unwind and data

[data.bin](data.bin) contains 301 independently placed bytes. All match
raw with no dynamic slots inside these windows.

| VA | Bytes | Source and placement |
| --- | ---: | --- |
| 0x481548 | 20 | Five compiler PC32 entries bounded by the aligned diagnostic end and the next table LEA at 0x176faa8 |
| 0x1080c34 | 84 | FDE between those for 0x176cc20 and 0x176ed40, with the shared CIE at 0x103d604 and rust_eh_personality |
| 0xbae1c4 | 8 | Header row between the sorted entries for 0x176d630 and 0x176eca0 |
| 0x19e66c | 189 | Parsed LSDA with 30 call-site records, placed before the authorization converter's LSDA at 0x19e72c |

All table arms, call-site starts and ends and landing pads are checked
against instruction boundaries. The object FDE has four extra terminal
DW_CFA_nop bytes for eight-byte alignment. Ordinary CFI padding remains.
The compiler emits a 192-byte LSDA section. Three trailing alignment bytes
are excluded. The shared CIE, personality, caller, GOT and vtables are
witnesses only. Whole-node, allocator and transitive helper identity,
behavioral equivalence and the component gates remain open.

## Offline evidence

Change type is non-UI. [offline.log](offline.log) records the Linux build
and replay, with the scratch prefix shortened. [records.json](records.json)
contains the comparison offsets, complete masks, disjoint references,
control failures and placed hashes. Fourteen corruption controls include
wrong GOT and table entries, swapped hash calls, a repeated setter, a
misplaced relocation, wrong source coordinates, damaged unwind records
and an extra dynamic relocation.

From the repository root, use Python with Capstone 5.0.7. The rebuild also
needs Linux x86-64, the cached locked crates and rustc 1.95.0.

```sh
p=research/work-items/RE-009-i3910-dep-archive-callee
bash "$p/build.sh" work/replay-archive-wire
python3 -B "$p/verify.py"
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The default verifier uses the preserved compiler capture. The build script
also runs a strict comparison of the newly captured compiler records.

