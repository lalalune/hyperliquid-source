# RE-010 #3912 · DelayedAction at 0x3bee640

Action-wire on Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 34fbc31e583. Static comparison. No captured code or harness ran.

## What changed the result

The [earlier probe](../RE-022-i3924-delayed-action-vecref-serialize/README.md)
reached 153 of 308 instructions. The caller at 0x4129620 writes a sequence
of unknown length and calls this owned-buffer writer. The [sibling at
0x2755c50](../RE-005-node115-delayed-action-rmp-writers/README.md) handles
the same six fields in 1,228 bytes. It calls a newtype serializer for the
user address. In this 1,255-byte FDE the address at +0x110 feeds an inlined
42-byte text buffer and a call through 0x64e4d08 to 0x2eabb50. That suggests
bypassing the extra newtype call.

[compare.py](compare.py) stages the existing MIT sibling probe in ignored
work space and adds `#[serde(transparent)]` to Address. It retains the
original field types, allocator, vendored dependencies, lockfile and
16-unit thin-LTO release configuration. This is a code generation
hypothesis. The bytes cannot establish that the original type had this
attribute. The compiler objects are retained locally using save-temps.
The linker is disabled for the final crate.

## Result

Two independent build directories gave the same unplaced object bytes.
The complete [0x3bee640, 0x3beeb27) FDE has 1,171 raw equal bytes,
26 four-byte relocation fields and 1,151 equal fixed bytes. The unwind
program and augmentation agree. There is no LSDA. [records.json](records.json)
retains the unplaced hash, operands, constant content, CFI and helper
comparisons. The shared verifier rejects six applicable corruptions.

[place.py](place.py) checks every operand against the instruction stream
and each constant or GOT slot against the ELF. It computes signed PC-relative
displacements from the observed destinations, never copying target bytes.
All 1,255 placed bytes match with no mask. Changing each of the 26 destinations
in turn fails comparison. This uses #115 layout and does not establish a link.

Six of eight referenced functions have matching fixed bytes in this build.
The integer writer at 0x3d51450 is 901 bytes versus 926 built. The Action
stand-in is 19 bytes versus 10,621 at 0x36b3f80, which has a separate
action-wire comparison. Both remain different in this build. No helper,
whole-node or gate credit follows from this writer.

## Reproduction

From the repository root with rustc 1.95.0 and system jemalloc. The
[log](offline.log) includes two clean builds, replay and negative controls.
Use fresh directories for builds. The reader of archived data needs no build.

```sh
p=research/work-items/RE-010-i3912-delayed-action-3bee640-115
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/compare.py" --controls
python3 -B "$p/place.py"
for run in a b; do
  HLM_TARGET="$PWD/work/delayed-3bee640-$run" JEMALLOC_OVERRIDE=/usr/lib/libjemalloc.so \
    python3 -B "$p/compare.py" --rebuild --controls
done
```
