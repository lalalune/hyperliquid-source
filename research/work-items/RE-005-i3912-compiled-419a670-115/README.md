# RE-005 #3912 · namedOutcomes child at 0x419a670

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Base 3a2ab957b183a2955a8848616ff36a956d078d9c. Partial action-wire
evidence only. Identity remains false. No registry credit or gate changes.

## Result

The parent at 0x44bfe10 passes input +96 in r8 and UnvalidatedCollection
to the call at 0x44bffdb. FDE 0x1292794 gives [0x419a670,0x419aa96).
[baseline.log](baseline.log) preserves the prior encoder log excerpt.
That 728-byte child missed by 334 bytes. Its object was unavailable for
a fixed-byte comparison.

| Build | Size | Signed gap | Raw equal | Equal outside object RELA |
|---|---:|---:|---:|---:|
| Default thresholds | 647 | −415 | 61 | 51/603 |
| Pair | 1124 | +62 | 79 | 70/990 |
| Extra O3 pass | 1054 | −8 | 72 | 60/966 |

[offline.log](offline.log) compares only coincident offsets through the
shorter extent, excluding four bytes per object PC32, PLT32 or GOTPCREL
field for the last column. No alignment, target masking or patching.
The 62 excess bytes remain unmatched. The gain is in call and data
attribution. The default build calls the iterator closure twice. Pair
inlines it and exposes four array length calls, six borrowed fallible
string calls and two buffered Vec string calls. All eight have matching
row offsets (+8/+16 then +32/+40) and compare rax with 2 before branching.
Extra O3 removes both buffered checks and one deallocation call.

The v0 symbols support Serializer<&mut FallibleWriter> and Vec<Pair>
with a two-string tuple struct. The object and target each reference
the 14-byte expected tuple error and the 525:17 checked increment.
Target 0x6481ff8 resolves via RELATIVE to 0x43ec7e. The build remaps the
source directory using the separate 61-byte decoder path at file offset
0x43ca47 in the authenticated node. This prefix is a compiler input.
The line and column follow from vendored source. Replay compares all 61
encoder path bytes and logs the suffix and SHA-256 of the full path.
All 22 target displacement flips change the decoded reference map.
Role counts include sequence end, reserve and unwind. They do not prove
helper identity. Buffered and fallback block order differs. The object
also retains the allocation shim and uses a different stack frame.
Allocator/GOT binding, unwind tables, nominal names, original attributes,
runtime behavior and whole-ELF identity remain open.

## Offline replay

From repository root with rustc 1.95.0 (59807616e), Linux x86-64 std,
Python 3.12, Capstone 5.0.7 and pyelftools 0.33. Tested on a macOS host.
Only Rust objects and dependency rlibs are produced. No link or execution.

~~~sh
set -e
p=research/work-items/RE-005-i3912-compiled-419a670-115
(cd "$p" && shasum -a 256 -c MANIFEST.sha256)
t=$(mktemp -d)
for n in 1 2; do
  python3 -I "$p/build.py" . "$t/$n"
  python3 -I "$p/check.py" . "$t/$n" > "$t/$n.log"
  cmp "$p/offline.log" "$t/$n.log"
done
for m in default pair extra; do cmp "$t/1/$m.o" "$t/2/$m.o"; done
~~~

[child.rs](child.rs) takes the visitor function address to preserve the
r8 vector argument. Named supplies a dynamic name. Other consumers retain
shared writer and reserve methods. These are compiler context hypotheses.
[build.py](build.py) uses the repository's serde/core 1.0.229, byteorder
1.5.0, num-traits 0.2.19, rmp 0.8.14 and rmp-serde 1.3.0. It expands
paste identifier joins and serde private module templates without running
proc macros or build scripts. Disposable sources hint inline for write_marker,
always for the compound constructor and never for write_str, sequence end
and the visitor. Pair sets LLVM inlinehint and inline thresholds to 700 and
100. New files are MIT. Vendored dependencies retain their licenses.
