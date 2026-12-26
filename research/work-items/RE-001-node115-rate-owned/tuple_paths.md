# RE-001 #3929 · Which rate iterator takes the second tuple header?

ABCI, Linux x86-64 hl-node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Reference `e558ef9e57044b574eaedf34351c5647cdc0fb97`.
Static supplement to [the rate comparison](README.md) and the
[stream trace](../RE-001-node115-stream-latest/README.md).

Neither iterator needs a second header on the checked success paths.
The two iterator arms merge **before** the sink decision. The key
serializer either finds the tuple header already written or emits
it and marks it written. The value serializer then receives the
second member directly.

## Instructions and data flow

ELF VAs, exclusive ends in [tuple_paths.log](tuple_paths.log).
In 0x52888f0 the comparison at 0x5288a44 selects the split-slice
iterator for tag 2. On its nonempty path the cursor advances 48 bytes
and R12 takes the old cursor plus 24. The other path calls 0x5133d90,
taking RBX and R12 from RAX and RDX. Both deliver nonnull RBX to
0x5288b1c. This compares the word at RSP+0x90 with H = 2^63.
Equality selects the original sink. Inequality selects the buffer.

| Sink | Tuple at RSP+ | Key call | Key helper | Skipped call | Value call and destination |
|---|---|---|---|---|---|
| Original | 0x60 | 0x5288bd5 | 0x531fe80 | 0x5288c15 | 0x5288c9a → 0x5a02460 |
| Buffer | 0xc0 | 0x5288d4b | 0x5320910 | 0x5288d94 | 0x5288e33 → 0x5a02200 |

Both paths pass RBX as the key and later R12 as the value. This agrees
with the [separate use of the key adapter](../RE-001-node115-cloid-tracker-writers/README.md).
The tuple state starts with words (H or 0, 1, 0), a sink pointer and
a count of two. The byte at sink+12 equal to 2 selects zero. Otherwise
the inline 0x92 store precedes initialization with H.

* The helper saves the tuple pointer in R15. Negating H overflows, so
  JNO falls through and the helper bypasses the header. H stays in place.
* For zero, JNO reaches a header call with count two. On success the
  pending byte count and capacity are both zero, skipping both the byte
  loop and release. The store at 0x531ff47 or 0x53209d7 sets [R15] to H.
* Both then pass capacity 42 and width 20 to the conversion slot. String
  success places H+4 in the separate result slot. Header or string failure
  returns H there and takes the caller's failure branch.
* After success the original tuple word therefore equals H. The jumps
  at 0x5288c00 and 0x5288d7c bypass the second header calls. Scanning
  direct branches in the parent finds no extra entry into either block.

## Limits and reproduction

Assume normal System V returns, valid iterator and serializer objects,
and no aliased writes into private caller slots. This is a local
implication for the shown setup paths. It does not establish how often
either sink occurs, all allocation paths, unwinding or nominal key type.
No target execution, new byte registration or gate change.

From repository root with the pinned FDE index. Checked with Python
3.14.5 on macOS arm64 and Capstone 5.0.7.

```sh
p=research/work-items/RE-001-node115-rate-owned
python3 -B "$p/tuple_paths.py" | diff -u "$p/tuple_paths.log" -
PYTHONPATH=tests python3 -B -m unittest test_rate_tuple_paths_115
```

The log preserves raw bytes. Ten last-byte bit flips after digest
validation exercise the row offset, sink branch, key targets, header
guards, state writes and success markers.
