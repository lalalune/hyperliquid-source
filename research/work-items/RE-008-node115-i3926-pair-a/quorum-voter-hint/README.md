# RE-008 #3926 · Remaining voter count at both allocation sites

Consensus, Linux x86-64 #115, SHA-256
a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301.
Base ee0e0c47cccb5b0e308a917216b92714cda23782. MIT. Static ELF
analysis and rebuilt Rust harness tests only. No captured execution.

## Reproduce

Repository root, rustc 1.95.0 (59807616e), GNU ar, Python 3.12.3,
pyelftools 0.33, Capstone 5.0.7. Same sysroot dependencies and
licenses as quorum-grow-link. No Cargo changes.

~~~sh
export PYTHONPATH=work/elf3926
p=research/work-items/RE-008-node115-i3926-pair-a
q=$p/quorum-voter-hint
w=$(bash "$p/quorum-drain-archive/build.sh")
bash "$p/quorum-grow-link/build.sh" "$w"
bash "$q/build.sh" "$w"
python3 "$q/check.py" "$w" >"$w/result"
cmp "$w/result" "$q/trace.log"
bash "$q/test.sh" "$w"
"$w/tests" --test-threads=1
~~~

## Evidence

The historical probe's borrowed iterator inherits (0,None). Its
1696-byte projection allocates 80 bytes initially and requests one
extra key at capacity. In #115 the first tree remainder comes from
rsp+176 at 0x22be0ae, the later one from rsp+96 at 0x22be2b0.
Tag 2 instead sums two pointer differences divided by 96 (shift
five then multiply by the modular inverse of three). Both paths
saturate remaining + 1. Initial capacity has a floor of four and
the checked allocation uses 20 bytes per key. The reserve call
passes alignment 1 and stride 20. The full-capacity branch may
be unreachable for valid exact-size iterators.

The packet adds an exact size hint to a private build of the
vote-quorum-variants base and isolates tree stepping as in the
RE-001 round probe. Only the lower bound is established here.
The upper bound follows the backing iterators. Existing shared
node115-base already forwards hints. No shared edits.

Six ThinLTO vote objects repeat across builds. Both calls from
0x28aa050 still reference the same specialization. trace.log
retains both complete bodies, the target FDE and relocations.
These are independent instruction ranges in original ELF VAs.
S+A-P uses the recorded symbol or cell with no masking.

| archive offset | target VA | raw | placed |
|---|---|---:|---:|
| 0xf8 | 0x22be0b6 | 59/63 | 63/63 |
| 0x318 | 0x22be2b5 | 39/42 | 42/42 |
| 0x42f | 0x22be3be | 18/21 | 21/21 |
| 0x469 | 0x22be3ea | 13/17 | 17/17 |

Both comparator arguments now use rsp+7. Replay reproduced twice
and rejected 143 one-byte changes. tests.log records the old
five-row failure, new split-ring and tree checks (21 cases up to
513 rows), and two baseline tests. Tests link joined.rs with the
test allocator. The grow.rs archive is static evidence only.

## Limits

The new 1208-byte body still exceeds the target 1177. Frame size
is 248 versus 216 and the null-allocation path is laid out
differently. No whole-function or original compiler claim.
Foundation already lists node115-borrowed-address-set-22bdfa0.
No registration or gate. Next follow both next_tree edges to
determine whether the rebuilt iterator itself survives outlining.
