# RE-001 · Which reads and decrements survive the #115 teardown branches?

Foundation utilities, #3906. Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
The comparison base is `528b97fb308e0010576f38f72b235d953ae0ab74`.
It already includes the 54 reviewed changes in [review.tsv](review.tsv).
Two models share 0x5d50170. Repeated PRs, aliases and helper ranges do
not add primary windows.

## Observations and interpretation

* 0x5d5598f and 0x5d559ab call 0x5d350c0 on non-null fields at +0x38 and
  +0x28. The packed 1/1 branch stores zero at 0x5d35117 before calling
  slot +0x10 and tail-dispatching +0x18. Otherwise the low dword is
  decremented. An old value of one sends control to 0x5d35070. Its call
  at 0x5d3507b precedes the upper dword decrement at +0xc, both plain
  and locked. Only an old upper dword of one selects slot +0x18.
  The model calls these strong and weak counts, destruction and deletion.
  Destruction and deletion are separately visible. The tests sample
  the packed word at the destroy event as well as after release.
* At 0x5d50f72 and 0x5d51a05 a 64-bit add directly feeds a zero branch.
  With an all-ones count and one second-chunk entry, the walk reads no
  pointers. Container resets still run.
* At 0x5d5a554 the null map bypasses its chunk array. The three vector
  tests at 0x5d5aeaa, 0x5d5aefa and 0x5d5af46 and the holder test at
  0x5d5af6f bypass capacity-end loads on a zero begin address. Zero
  includes an integer with only bits above bit 63 set. The model
  refuses malformed synthetic ranges such as a null begin with elements.
  This input guard makes no claim about corrupted native memory.
* The string list forms capacity plus one on heap paths at 0x5d5a757
  and 0x5d5a771. The node list scales counts by eight at 0x5d5b033
  and 0x5d5b061. Both use qword arithmetic.

[excerpts.log](excerpts.log) retains virtual addresses, instruction bytes
and Capstone 5.0.7 output. The verifier decodes every byte of the 46
primary unwind ranges and five sibling or helper ranges, checking each
FDE, SHA-256 and unmasked comparison to the existing registered source.
FDE ends are exclusive. The excerpts show selected instructions only.

## Offline replay

From the repository root with Python 3.14.10, Capstone 5.0.7 and pytest,
run the following in Bash. The base control uses the same test files
with the earlier model modules in a temporary directory under work/.

```bash
export PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=.:tools
p=research/work-items/RE-001-node115-teardown-widths
python3 -B "$p/verify.py" | cmp - "$p/excerpts.log"
mapfile -t tests < <(tail -n +2 "$p/review.tsv" | cut -f7 | tr ',' '\n' | grep -v '^-$')
base=528b97fb308e0010576f38f72b235d953ae0ab74
tmp=$(mktemp -d "$PWD/work/teardown.XXXXXXXX")
mkdir "$tmp"/{tests,tools}
cp "${tests[@]}" "$tmp/tests/"
for f in $(tail -n +2 "$p/review.tsv" | cut -f6 | tr ',' '\n' | grep -v '^-$'); do git show "$base:$f" > "$tmp/$f"; done
for d in artifacts research docs provenance src; do ln -s "$PWD/$d" "$tmp/$d"; done
run_cases() {
    python3 -B -m pytest -q --tb=short "${tests[@]}"
    for f in "${tests[@]}"; do if grep -q __main__ "$f"; then python3 -B "$f"; fi; done
}
(export PYTHONPATH=".:tools:$PWD/tools:$PWD"; cd "$tmp" && run_cases)
run_cases
```

[offline.log](offline.log) includes the base failures and final results.
Four pytest failures and two standalone failures overlap on the chain
walk, leaving five distinct regressions. Test order can vary. Model
events do not simulate races, memory faults or the internals of virtual
calls. No captured executable ran. No new Rust build, placement, code
coverage or identity gate is claimed. The next open question is whether
the other shared-release callers require the same post-callback count
observation.
