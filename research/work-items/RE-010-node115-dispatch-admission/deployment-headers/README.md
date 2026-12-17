# RE-010 #3924 · HIP-3 deployment headers at selector arm 68

Component `action-dispatch`, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Baseline `347aadbdbf2c9ba414426418d0f72989f0eaf642`. The component was unchanged
on refresh to `0fa6b4caa5e2aa1b6d4b78b83555ec1839b5f72a`.

## What reaches the resolver?

[Static excerpts](native.log) use linked ELF VAs and exclusive FDE ends.
At 0x2bdb5b8 the selector subtracts 0x86. Slot 68 of the relative table at
0x60a080 adds eight to the action pointer and calls 0x2947ff0. The byte
there indexes 0x5fe5ac. Following the pointer into RDX gives these offsets
from the original tag.

| Kind | Callee | Header | Unsigned qword |
| --- | --- | --- | --- |
| 3 | 0x2c4faf0 | +0x10 | +0x20 |
| 15 | 0x2c4faf0 | +0x28 | +0x38 |
| 6 | 0x2c66a20 | +0x10 | +0x28 |
| 7 | 0x2c66fe0 | +0x10 | +0x28 |
| 8, 9, 10 | 0x2c66730 | +0x10 | +0x28 |
| 12 | 0x2c672c0 | +0x10 | +0x28 |
| 13 | 0x2c66d00 | +0x10 | +0x28 |

The [coin parser](../../RE-010-i3924-action-dispatch-perp-coin-parsers-wave4/README.md)
branches on length above 100. The five [map validators](../../RE-010-i3924-action-dispatch-map-single-dex-wave5/README.md)
continue below 0x2711. Oversize returns 0x158 with RDX at result +8.
Each map path starts with zero index and absent DEX in R13. Zero collected
keys skip the loop and return 0xf8 (e.g. 0x2c66b33 → 0x2c66b7e → 0x2c66c4a).
The selector propagates the error word at 0x2948286 or 0x294844f.

For a well-formed decoded map, count zero implies no collected keys.
`SelectorState::deployment` can therefore reject it before the callback.
The existing Rust error projection keeps the tag only. Short byte slices
return the local `Truncated` error. No native malformed-pointer behavior is
inferred. The tests use synthetic headers, poison neighboring words and
check callback slices, targets and errors. The prior success fixture now
declares one entry for map kinds. Coin resolution, map referents and mixed
DEX validation remain delegated. Next, trace per-key resolution through
0x2c66560. No body comparison, masks, equivalence or gate credit.

## Evidence

Change types: non-ui

[Before](before.log) both new tests reached the callback on oversize
(exit 101). [Upper bounds alone](bounds.log) still forwarded the empty
map (exit 101). [After](after.log) all three deployment tests pass.
[Suite summaries](suite.log) cover 121 passing tests. These are raw
offline test excerpts excluding compilation and dependency warnings.
Only reconstructed Rust ran. No captured code ran.

## Replay from the repository root

Use the existing `make index fde-index` output, GNU objdump 2.42,
Python 3.12.3, Cargo 1.97.1 (c980f4866), rustc 1.97.1 (8bab26f4f),
x86_64-unknown-linux-gnu. The static command selects instructions and
omits unrelated symbol annotations. Both tables are in the first LOAD
where file offsets equal VAs.

~~~bash
n=artifacts/node/115/hl-node
echo "a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301  $n" | sha256sum -c - || exit 1
python3 - <<'PY'
import struct
with open('artifacts/node/115/hl-node','rb') as f:
    for base, slots in [(0x60a080,[68]), (0x5fe5ac,[3,6,7,8,9,10,12,13,15])]:
        for i in slots:
            f.seek(base+4*i)
            b=f.read(4)
            print(hex(base),i,b.hex(),hex(base+struct.unpack('<i',b)[0]))
PY
for a in 2bdb5b0 2947ff0 2c4faf0 2c66a20 2c66fe0 2c66730 2c672c0 2c66d00; do
  end=$(awk -v x="0x$a" '$1==x{print $2}' work/index/node-115-fde.tsv)
  echo "0x$a..$end"
  objdump -d -Mintel --insn-width=10 --start-address=0x$a --stop-address="$end" "$n" |
    sed 's/ <.*//' | case "$a" in
    2bdb5b0) sed -n '/^ 2bdb5b5:/,/^ 2bdb5d6:/p; /^ 2bdb67f:/,/^ 2bdb686:/p' ;;
    2947ff0) sed -n '/^ 2948008:/,/^ 2948019:/p; /^ 2948038:/,/^ 294805c:/p; /^ 29480f1:/,/^ 2948148:/p; /^ 2948189:/,/^ 29481ae:/p; /^ 294831a:/,/^ 2948338:/p; /^ 29483e7:/,/^ 294840b:/p; /^ 2948\(286\|44f\):/p' ;;
    2c4faf0) sed -n '/^ 2c4fb01:/,/^ 2c4fb0f:/p; /^ 2c4fbde:/,/^ 2c4fbe2:/p; /^ 2c4fc\(4e\|61\):/p' ;;
    *) sed -n '/\[rdx+0x18\]/,/mov .*\[rbx+0x8\],rdx/p; /call   23/,/cmp    rbp,rbx/p; /cmp    rbp,rbx/,+1{ /je /p; }; /mov    WORD PTR .*0xf8/,+3p; /mov    ax,0xf8/,+1p' ;;
    esac
done
~~~

For the negative run use the patched tests with baseline selection.rs.
For the intermediate run omit only the count-zero rejection. Run the
four suites on the final patch.

~~~bash
cargo +stable test --locked --offline --manifest-path src/action-dispatch/Cargo.toml --test handler_admission deployment_ -- --test-threads=1
cargo +stable test --locked --offline --manifest-path src/action-dispatch/Cargo.toml --test handler_admission --test selector_limits --test key_selector --test selection_cleanup
(cd research/work-items/RE-010-node115-dispatch-admission/deployment-headers && sha256sum -c MANIFEST.sha256)
~~~
