# RE-009 #3910 · Which archive cleanup does the reader actually reach?

Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
All node addresses are ELF virtual addresses. Both the node and the
generated Rust probes were inspected statically.

The 696-byte pair cleanup at **0x26b51d0** can match all 24 direct
references, including the two calls to 0x26ac2d0. That build loses
three matches in the 1,484-byte scan. Keep the
[40/41 scan](../RE-009-i3910-scan-pair/) as the stronger reader result.
This packet supplies no replacement, ownership change or new coverage.

| One Cargo link per row | Scan 0x2698000 | Pair 0x26b51d0 | BlockBody bytes | BlockBody 0x26ac2d0 |
| --- | ---: | ---: | ---: | ---: |
| [Earlier 251](../RE-009-i3910-scan-pair/links.json) | 40/41 | 22/24 | 429 | Different extent |
| cold46 | 40/41 | 22/24 | 451 | Different extent |
| key3 | 37/41 | **24/24** | **446** | 11/13 |

In both new links the displacement at scan +0x4f9 reaches the pair
whose fields at +0x2b and +0x233 both resolve to the same BlockBody
drop. The [full captures](links.json) record each linked destination,
the actual compiler objects, relocation addends, rejected helpers and
unwind data. The call at scan +0x4c5 still reaches a 514-byte projection
with 119 non-field differences beginning at +0x134.

## Where the extra bytes come from

An unwind from the transaction walk leaves an ommer list and optional
withdrawals to release. The call at BlockBody +0x188 handles the ommers.
The first differing operation in the optional field cleanup is at
+0x18d. The three builds follow different paths there.

* The earlier 429-byte body advances to +0x30 in the value and calls a
  [34-byte Option<Withdrawals> destructor](option.json) at +0x194. That
  routine uses `neg`, `jo` and `jae` before the sized free.
* The 451-byte body inlines those same tests. On the capacity word
  `neg` reports overflow for the absent-value niche, i64::MIN. The
  carry flag is clear for zero. Both branches skip the free.
* At #115 and in the 446-byte build the unwind path uses
  `test rax,rax` at +0x191 and `jle` at +0x194. The branch skips
  the free if capacity is nonpositive. Both encodings agree on the
  valid niche and every nonnegative capacity. They disagree on −1,
  which is outside that domain. The shift by four and scale by three
  produce 48 bytes per element.

The two new links have the same archive dependency settings, 32
codegen units, optimization level 3 and the
[251 library inliner threshold](../RE-009-i3910-scan-pair/prelink.sh).
The source staging, locked graph, ThinLTO, native dependencies and
overflow checks come from the earlier reader. The final application
in **cold46** uses optimization level 2 and
`-Cllvm-args=-inline-cold-callsite-threshold=46`. All previous scan
fields survive. In **key3** the application uses optimization level 3
and the default cold threshold. Two safe function-pointer retains in
the private harness keep both key helpers callable with a Prefix
reference. See [build.sh](build.sh) for the complete source difference.

Without those two retains the [level-3 control](early.log) measured 1,494
bytes. The retained helpers restore the exact 1,484-byte scan body
outside the fields, but now both helpers return the result pointer
in RAX. This adds a three-byte `mov rax,rbx` and changes register
allocation. Prefix::key measures 244 versus 241 bytes at +0x87 and
+0x9d. Prefix::key_prefix measures 227 versus 224 bytes at +0xaa.
The remaining BlockBody failures are the two calls
at BlockBody +0x31 and +0x161 to 0x23001a0, 1,056 versus 330 bytes.

## Inlining and the key helper signatures

[optimizer.log](optimizer.log) separates the Cargo remarks, a
controlled comparison with LLVM opt and the final compiler modules.
The remarks include multiple copies of the same Rust types. The
controlled comparison holds the imported cold46 modules fixed.
LLVM estimates the optional destructor at 45 for level 2 and declines
the call at a cold threshold of 45. Increasing only that threshold to
46 admits the call. Level 3 estimates 35 and admits it against 45.
The level-3 diagnostic also promotes the prefix argument to a data
pointer and length. Neither the estimates nor the diagnostic modules
are used to score a link.

The final Cargo modules show the actual tradeoff. Under cold46 both
key functions retain internal fastcc linkage. The two capacity tests
in the body compare against i64::MIN. Under key3 the retained
functions have hidden linkage with explicit sret results. Their self
arguments remain references. The capacity comparison on unwind is now
signed greater-than-zero. The original normal-path test against the
niche remains in both builds.

## Limits of the comparison

The 446-byte BlockBody has the same unplaced digest as the
[earlier value-ownership result](../RE-009-node115-archive-value-ownership/).
It agrees at all 394 bytes outside 13 four-byte relocation fields.
[extract.py](extract.py) uses the LLD map and the actual calls to
select its precise definition among the duplicate bodies. The pair
and the selected definition are in the same object. This avoids
choosing a different copy by size. The original classifier's overlay
of observed operands is discarded. The scan and pair reuse previous
placement evidence. The BlockBody comparison checks direct references
and makes no independent placement claim.

[verify_edges.py](verify_edges.py) checks every field against the
unchanged reference classifier, verifies the prior scan and pair
placements and checks CIE, CFI, personality, LSDA and 15, 14 and six
call sites respectively. It explicitly requires rejection of key3 by
the old no-regression rule. It also rejects edits to each of the 78
linked operands, corrupted exception tables and a caller borrowed
from another link. [repeat.log](repeat.log) records the second extraction.
[replay.log](replay.log) records the separate local check.
The checks model branches over the valid capacity
domain. They establish no runtime exception result. The compiler
options are hypotheses about code generation. The original production
flags and full transitive equivalence remain unknown.

## Reproduce

Use the same authenticated node, Python with Capstone and NumPy and
offline Rust 1.95.0 toolchain as the [previous build](../RE-009-i3910-scan-pair/).
From the repository root the local static replay is

```sh
p=research/work-items/RE-009-i3910-pair-cleanup
(cd "$p" && sha256sum -c MANIFEST.sha256)
python3 -B "$p/verify_edges.py"
```

The build checks all 86 earlier input pins. If the checkout contains
the [shared registration change](../RE-009-i3910-arguments-link/),
first restore those two historical inputs privately. These steps
were [checked](stage.log) against the updated sources. They leave
the originals and the earlier manifest intact.

```sh
root=$(mktemp -d)
pins="$root/old"
dir="$root/checkout"
python3 -B research/work-items/RE-009-i3910-arguments-link/stage.py "$PWD" "$pins" --force
mkdir -p "$dir/src/node115-db/src/owned_db_home" "$dir/work"
ln -s "$PWD/research" "$PWD/tools" "$PWD/artifacts" "$dir/"
for file in src/node115-db/src/owned_db_home.rs src/node115-db/src/owned_db_home/directory.rs; do
    cp "$pins/$file" "$dir/$file"
done
for folder in src src/node115-db src/node115-db/src src/node115-db/src/owned_db_home; do
    for file in "$folder"/*; do
        test -e "$dir/$file" || ln -s "$PWD/$file" "$dir/$file"
    done
done
cd "$dir"
sha256sum -c research/work-items/RE-009-i3910-scan-pair/inputs.sha256
```

For the Linux rebuild, set NATIVE_DIR to the absolute directory
containing the native checkpoint librocksdb.a and libsnappy.a files.
The [clean build log](build.log) records both digests. The run used a fresh
Cargo target on one CPU of an existing Linux worker. Binutils and
the Rust LLVM tools including opt are required.

```sh
mkdir -p work
NATIVE_DIR="$NATIVE_DIR" nice -n 17 bash "$p/build.sh" work/pair-cleanup
python3 -B "$p/verify_edges.py" work/pair-cleanup/evidence
python3 -B "$p/optimizer.py" work/pair-cleanup
```

[option.py](option.py) separately inspects the earlier retained probe
with `python3 -B "$p/option.py" work/scan-pair`. That step requires
the corresponding earlier build directory. Image addresses and ELF
digests are observations from individual builds.
