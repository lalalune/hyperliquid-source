# RE-010 #3912 · SetBole at 0x46b68e0

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base c8c329c6df4. Static comparison with a Rust rebuild. No execution
of the captured node.

## Which variant types account for the 10-byte size difference?

The [earlier pretty serializer build](../RE-005-node115-vote-msgpack-serializers/)
produces a 2,673-byte SetBole. The complete target FDE is
0x46b68e0..0x46b735b, 2,683 bytes. Its table at 0x7d6ef4 has 18 entries
after subtracting two from the first word with a fallback to entry one.
[Body interpretation](../RE-010-i3912-exchange-receivers-115/bole.log)
shows that b carries optional text, while adl carries t and w as words
and validates w against a bound in the executor.

[build.sh](build.sh) changes just those two representations in a scratch
copy of the MIT model. It keeps the existing dependencies, codegen unit
partition inputs and Rust flags. The original source and negative result
are unchanged.

* B(Option<Text>) with w as u64 produced 2,676 bytes. In the adl arm,
  0x46b6a0f loads the word at +16 into rdx. At 0x46b6a13 the node
  loads the w key at 0x7d9fae into rsi. The candidate loaded the value
  directly into rsi and omitted the seven-byte key load.
* With w as Unvalidated<u64>, the shared field serializer receives the key
  and value. Its object call at +0x142 corresponds to 0x46b6a22 targeting
  0x4734530. This model matches the complete writer. The machine code
  does not uniquely identify the original type spelling.

## Comparison

[Two](offline.log) [builds](repeat.log) give the same unlinked bytes and
104 RELA fields. Rust symbol hashes in their logs differ. The
[record](comparison.json) retains the first build's names, offsets and
addends, immediate helper comparisons, table and frame. R1 ownership
is probable from the full variant set, the matching SetBole definition
and the [other writers](../RE-005-i3912-set-bole-pretty/).

* [Raw object](body.bin) agrees at 2,291/2,683 positions. Mask only
  104 four-byte object fields, all addend -4, for 2,267/2,267 fixed bytes.
  The [placed code](placed.bin) agrees at 2,683/2,683 with each field
  computed as S+A-P using the decoded #115 destination as S. All 104
  incremented addends fail the operand checks.
* All 18 signed table entries computed from object label offsets agree
  and point to instruction boundaries. Each one-byte target shift fails.
  The 44 literal references agree. Two serde_json panic locations agree
  on file suffix, line and column. Build path prefixes differ.
* All 51 direct calls have helper comparisons. Seventeen of 18 distinct
  destinations agree outside the helpers' own relocation fields. The
  RawVec reserve helper 0x43bd910 differs, 127 compiled bytes against
  142 target bytes, at nine call sites. Four indirect calls use the
  memcpy slot and two the panic slot. No helper or nested edge credit.
* The resolved CIE and FDE agree. No LSDA. This comparison does not prove
  the original link layout, runtime equivalence or component identity.

## Reproduce

Run at the repository root with rustc and Cargo 1.95.0. Use fresh
directory names. The last command checks the stored record without
building. The stored record preserves the first build's symbol hashes.

~~~sh
p=research/work-items/RE-010-i3912-set-bole-pretty-115
for dir in freshbole repeatbole; do
    bash "$p/build.sh" "$dir"
    python3 -B "$p/verify.py" --objects "work/limits3912/$dir/target/release/deps"
done
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify.py" | diff - "$p/offline.log"
~~~
