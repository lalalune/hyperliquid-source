# RE-009 · #3910 · Checkpoint pruning in one Rust link

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Static ELF reads only. The captured node and compiled probes never ran.

## Scope

The [save-reference baseline](../RE-009-i3910-save-reference/) had two
pruning profiles. Its six-unit link reproduced the collector but changed
eight bytes in the time-zone helper. Its four-unit link reproduced that
helper but emitted a 708-byte collector. A five-unit link now reproduces
both in the **same PIE**. At `0x38c51f0` the unchanged
[Storage classifier](../RE-009-i3910-storage-reference-check/) accepts
**33 of 37 fields**, up from 32. All four writable references stay
`cell`. [records.json](records.json) contains only that caller.

The link also reproduces the 87 accepted fields of the
[lower checkpoint selector](../RE-009-i3910-save-followup/). Its
independent observation in [proof.json](proof.json) is a cross-check.
The selector receives no additional reference count or registry credit.

| Node caller | Bytes | Raw object equal | Raw link A / B equal | Equal outside RELAs | LSDA sites |
| --- | ---: | ---: | ---: | ---: | ---: |
| `0x38c51f0` prune | 1,268 | 1,130 | 1,130 / 1,134 | 1,120 / 1,120 | 10 |
| `0x25d3f20` selector | 3,467 | 3,069 | 3,072 / 3,073 | 3,059 / 3,059 | 32 |

## Evidence

* The call at `+0xb0` reaches the 486-byte in-place path collector
  corresponding to `0x3d5dab0`. Its 11 four-byte relocation fields
  come from the actual object.
* The `lea` at `+0x1eb` takes the address of the 14,641-byte Chrono
  `DelayedFormat` display method corresponding to `0x41cae90`. The
  method agrees outside 271 four-byte RELAs.
* All six direct calls at decimal offsets 3849, 3893, 4380, 4414,
  8274 and 10457 reach the same 1,791-byte `OffsetFormat` implementation
  corresponding to `0x41c9110`. It agrees outside 18 four-byte RELAs,
  including the previously different load order.
* The two callers share the recorded PIE hash. The original classifiers
  and placement checks compare the objects, all linked references, CFI
  and LSDA with #115. The code discards the classifier's target-operand
  overlay. The saved helpers contain the linked bytes and the object
  relocation tables. The 13 corruption controls include a damaged sixth
  call and the first byte of the earlier time-zone difference.

[retain.py](retain.py) only adds two separate collector instantiations
to the existing compiler fixture and takes their addresses in `main`.
The one- and two-byte arrays serve as compiler controls. They do not
identify any node types. The actual prune and selector sources remain
unchanged. In the accepted profile the collector, formatting method and
time-zone method must all match in the same executable. The check also
requires the selector’s 159-byte String cleanup and 938-byte iterator.

The pruning cell points to the 331-byte program-label initializer. Its
initial bytes and initializer form agree, but the runtime value is open.
The selector’s 15 argument-cache fields stay writable and its initializer
is 2,448 bytes versus 2,364 on #115. The vector scanner and upper selector
keep their prior links. The writer at `0x422f320` is outside this proof.
No additional registry bytes, release gates, filesystem behavior or
whole-build equivalence are claimed.

## Replay

Use the repository root, the #115 ELF, both earlier save packets, Python
3.11+ and the existing comparison tools. The static replay checks the
saved records, prior placements, helper edges and controls.

```sh
p=research/work-items/RE-009-i3910-prune-followup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/prune.py"
```

Two fresh Linux x86-64 builds re-run the classifier's deep search against
all post-LTO objects. Use rustc 1.95.0, a C toolchain, cached Cargo
dependencies and initially absent build directories. [offline.log](offline.log)
retains both outputs and shortens the checkout and cache paths. The recorded
builds used the cached jemalloc library with SHA-256
`57270df0b2d6cc7a21134ed97127ab92fe71f09d1dabf9d64e40f3fa244c03c2`.

```sh
for key in a b
do
    nice -n 19 bash "$p/build.sh" "$key"
    nice -n 19 python3 -B "$p/prune.py" --link "work/prune-followup-$key"
done
```
