# RE-001 #18083 — Which StepFill call produces the default buffer?

Storage, Linux x86-64 node #115, SHA-256
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Working tree base 064bf01124a451e757d67906794a225ac110e920.
This extends the parent step-fill record with a cross-check against the
standalone provider and a call-order oracle for PR #18084 at
31ab1c6d9176b4a09e8ff26c748e0609de24cbbe.

## Reproduce

From the repository root, with Python 3.12.3, Capstone 5.0.7 and GNU
readelf 2.42, run the following offline. Only the ELF is read.
The script uses readelf -WS, -wf and -Wr and Capstone x86-64 Intel syntax.

```sh
p=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-buffer-dispatch
python3 "$p/routes.py" | diff -u "$p/routes.log" -
(cd "$p" && sha256sum -c MANIFEST.sha256)
```

## Evidence

Observations in routes.log use unrebased ELF VAs. Two entire .eh_frame FDE
ranges decoded without gaps, [0x5f08790,0x5f08a2b) and
[0x5f05e10,0x5f05e7b). Relative relocations at 0x64cc688 and 0x64cc698
point there respectively. Both outer +0x50 comparisons reference 0x64ed7b0,
also relocated to 0x5f05e10. The jne at 0x5f08844 falls through on equality,
whereas the je at 0x5f0891f jumps back on equality. Both reach 0x5f0884a,
load the inner receiver from [rbx+0x50], then its vptr and call [rax+0x18]
at 0x5f08851. Inequality reaches call rax at 0x5f08928 instead.

The standalone body loads [rdi+0x50] and calls the same virtual offset at
0x5f05e2f. Both bodies test the returned buffer's first byte **after** this
call. Both short paths advance one byte. Both long paths pass buffer+5
as the limit to 0x61bd4f0. The separate ff5018 at 0x5f08961 feeds rsi
for 0x5f07670, outside the inline prefix path.

## Implementation and comparison

Inference from receiver and result use identifies 0x5f08851 with the model's
default_buffer callback. The outer provider body itself is bypassed on equality.
Before this check, the issue fixture returned (True, (1,5,256)) with only
inner_advance and inner_valid recorded. The binary requires a third indirect
call on that path. Event labels belong to the Python model.

Starting after optional perf handling at 0x5f087ee with zero width,
8/8 combinations of predicate identity, provider identity and prefix sign
passed (sign irrelevant on override). 3/3 rejected paths skip both providers.
2/2 standalone paths passed. Last-byte bit flips in the inner slot, comparison
displacement and standalone decoder target were rejected in memory (3/3).
Branch outcomes are supplied, control transfers decoded, calls assumed to
return normally, and stack guard success assumed. No captured execution.

## Results and limitations

Base make doctor passed. Base make verify authenticated #115 then failed on
a packet digest mismatch for src/node115-frame-stream/src/lib.rs.
Base make catalogue-check failed at tools/byte_progress.py:390 with
"Comparison evidence must be hash-pinned". Neither input was edited.
No Rust build, normalization, source byte registration or gate requested.
Dynamic inner vtable identity and decoder internals remain open. Next check
the model's event order including paths where the reader also obtains a buffer.

## Cross-module event comparison at 9319e50821b5d8d5b26f1b6c508169f364e4d192

The second replay (events.py and events.log) checks actual Python callback
order separately from the model's event list. It samples the list **inside**
default_buffer, before parsing. On #115 the relevant slot is called once
even when the prefix crosses 127 to 128. The decoder call in the latter case
is internal to the parse and has no injectable event.

For nonzero width with known predicate, valid inner, zero initial status
and no previous detail, 0x5f08961 supplies the input to the reader call
at 0x5f0896f. The model abstracts both as reader. After a successful reader
0x5f089ca rejoins 0x5f08819. Only the equal provider then calls 0x5f08851.
The override still uses 0x5f08961 but has zero default_buffer events.
Reader status 1 instead reaches report at 0x5f089ed and the status guard
at 0x5f08837 prevents either provider. These are conditional paths under
the stated inputs and stable receiver assumptions.

The base has 5/9 event trace mismatches, the reviewed diff 0/9. Both
actually invoke the expected Python callbacks and produce the same nine
results. The extra three refusal controls per revision are model-only.
Missing and non-callable inputs refuse before recording. Empty bytes
refuse after callback entry. No native malformed-buffer semantics inferred.

To replay from a checkout containing both reviewed commits, extract
the two reviewed files into ignored scratch space. The original review
used the MCP diff applied to an isolated copy of the unchanged base.
The replay accepts only the two file SHA-256 values printed in events.log.
The baseline omissions are asserted as historical observations.

```sh
p=research/work-items/RE-014-memtable-iterator-step-fill-115/re001-18083-buffer-dispatch
d=work/i18083
mkdir -p "$d"
f=tools/memtable_iterator_step_fill_115.py
git show 9319e50821b5d8d5b26f1b6c508169f364e4d192:$f > "$d/base.py"
git show 31ab1c6d9176b4a09e8ff26c748e0609de24cbbe:$f > "$d/review.py"
python3 -B "$p/events.py" "$d/base.py" "$d/review.py" | diff -u "$p/events.log" -
```

For one revision, run `python3 -B "$p/events.py"` against its checked-out
model. In the review VM the two-input command used
`tools/memtable_iterator_step_fill_115.py` and
`work/i18083/tools/memtable_iterator_step_fill_115.py` in that order.
The patch was confined to scratch. With the parent fixture directory
available, the original test script passed 21/21 on both copies and
the PR test script passed 2/2 on the patched copy. Integration belongs
to the coordinator. No new registered window. A remaining question is
which concrete inner receiver can supply the virtual +0x18 method.
