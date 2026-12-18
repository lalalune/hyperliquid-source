# RE-011 #3917 · Bridge code and shared data coverage

Linux x86-64 node #115,
`a6e2897cd051213d004802deca416e8eca62b7a8278fa39f249e98c3867b5301`.
Offline replay at `e8398345f8ca27a2cc60595f7031bc1f887f523a`. Only synthetic Rust tests and static parsing.

At `9a53e647e50d1d12d314335330857ced918c9b9f` the final coverage check
for Bridge waves 2, 4, 7 and 8 raised `ValueError: Unknown byte-window owner/target`.
Their temporary registries declared only Bridge. The coverage loader also
reads the independent data registry, including entries owned by other
components. A Bridge-only list cannot authenticate those owners.

The nine affected comparisons now supply the component declarations from
`research/components.json` when checking their staged code windows. The
code inputs are still limited to each packet. All checks on Bridge counts,
extents, source bytes, relocation fields and data owners remain in effect.
The original bodies, comparisons, registry, offsets, and negative results
are unchanged.

[Offline log](offline.log) reports each packet independently. The two
relocation studies can reuse earlier bodies. Their counts cannot be added
to the FDE waves as new coverage. A qualified field does not establish
every masked destination. No gate changes.
