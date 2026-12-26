# RE-001 #3906 · How a key reader distinguishes empty strings from failed reads

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base e558ef9e57044b574eaedf34351c5647cdc0fb97. The [visitor study](README.md)
left the copy path open. The [existing body comparison](../RE-002-i3929-tokio-rayon-peer-relocations/)
already covers the 205-byte key reader. This supplement traces the result
into both visitors. No new byte credit or gate change.

## Linked observations

At ELF VA 0x421aa05 the reader calls through 0x64e08f8 to 0x5c56b60.
The first dword of its stack result selects the following paths.

* Tag 2 writes the second word to output +8 and 0x8000000000000000 to
  output +0. No length is written here.
* Otherwise R14 holds the third word. The sign and zero tests at 0x421aa31
  and 0x421aa3e use the same TEST flags on the nonnegative edge. Zero
  skips both calls, setting R12 to 1 before the common three-word store.
  The output is (0, 1, 0).
* A positive length goes to 0x6355830 via 0x64df480. A non-null result
  becomes R12 and the destination of memcpy. RSI is the second stack
  word and RDX is the length. The import is identified by the unique
  GLOB_DAT relocation on 0x64df508 with undefined dynamic symbol 7.
  The common output is (length, destination, length). Negative lengths
  and null allocation results both call 0x141e264 with distinct first
  arguments 0 and 1. Behavior beyond those calls is outside the model.

On the first key-present path after 0x3f479f0 the visitors pass RSP+0x20
and RSP+0x28 at 0x374d960 and 0x375034f respectively. Both compare the
first output word to 0x8000000000000000, calculated by decrementing the
outer error marker in the prologue. Thus the empty key falls through.
Equality branches to 0x374da6d and 0x375044b. Both forward the second
word at +8 and restore the **outer** marker 0x8000000000000001 at +0.
Neither branch reads the undefined third word before forwarding.

This inference assumes SysV preservation of the callee-saved registers and
private slots. It does not establish allocator internals, all parser states,
or behavior on unwind. Next compare the cursor update on escaped keys.

## Reproduce

Run from the repository root with the pinned node and FDE index.
The [offline log](key_paths.log) includes raw bytes, all six indirect calls,
their dynamic relocations and seven independent in-memory bit flips after
the digest check. Captured code is never executed.

```sh
python3 -B research/work-items/RE-001-node115-foundation-json-integer-votes/key_paths.py
python3 -B -m unittest discover -s tests -p test_vote_key_paths_115.py
```

Checked on macOS arm64 with Python 3.14.5 and Capstone 5.0.7.
