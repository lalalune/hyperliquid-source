# RE-002 · RocksDB batch probe descriptor

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The [earlier evidence](../RE-014-batch-lookup-115/records.json)
retains the correct endpoints and a stale size of 1,415. The
FDE at .eh_frame +0x745964 uses CIE +0x730230. Its start and
extent give **[0x5f0d740, 0x5f0e2c7), 2,951 bytes**. The body
SHA-256 is `287e422a180db3ab26b3886265aa3bf5baecfba039e903efe8d855fcc25f7479`.
This corrects the active model test and preserves the historical packet.

## Descriptor reads

At 0x5f0da37 the code loads rbx from host +0xc60. The following
are the only descriptor reads before ebx is cleared at 0x5f0db84.

| Offset | Instruction | Width | Effect |
| --- | --- | --- | --- |
| +0 | 0x5f0da7a | 32 | Zero-extended word count |
| +4 | 0x5f0db56 | 32 | Unsigned comparison with the next round |
| +8 | 0x5f0da7c | 64 | Pointer to the word table |

The code copies the low hash dword to edx at 0x5f0da78, multiplies
the two zero-extended values at 0x5f0da8e and shifts right by 32
at 0x5f0da96. The table index is the high half of that product
XOR the round number. The first word load at 0x5f0db52 precedes
the unsigned test and jb at 0x5f0db5a. A low round count of zero
therefore still reads one word. The collected item count loaded
at 0x5f0da3e is a separate signed loop bound.

The [model](../../../tools/batch_lookup_115.py) preserves the
existing filter API checks for negative counts and rounds and
for non-integer inputs. These are Python preconditions.
The [tests](../../../tests/test_batch_lookup_115.py) exercise
overflow in both fields, the maximal product, unsigned branching,
access order and corruption in the second word.

## Offline replay

```sh
p=research/work-items/RE-002-node115-rocksdb-batch-probe-width
python3 -B "$p/verify.py"
python3 -B tests/test_batch_lookup_115.py
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

The [verifier](verify.py) decodes the FDE, checks raw instruction
bytes against GNU objdump, compares the complete function hash
and rejects the historical size, truncation and four mutations.
The [offline run](offline.log) passed all 58 model checks.
Five of the new checks fail against the model at
`5a1ecb7dbc43a9d97297cd4a6f077ba3492f0a23`.

The observed descriptor accesses establish the modeled behavior.
This packet adds no linked-code credit. It does not establish
the full batch algorithm or original symbol identity.
No captured executable was run.
