# Additional test suggested by the full release census

The original spacing experiment failed. This follow-up is retrospective.
A survey outside the 326-byte group found other whole archive releases,
with the transaction route inline, the second route at +248 and the third
at +496. The normal and unwind paths both select the same functions.
The writer is separately visible in the inline release and the trailing
+744 receipt path. Its release is the same target as in the two callees.

Evaluate the signed position of the second route's out-of-line drop
relative to its own writer. Train on complete *other* writer groups.
Require a single consistent direction, no false positives among **all**
other matching 153-byte releases, exact held-out roles on leaving each
other writer out and the same opposite direction on the independently
known blocks drop. Reject a tie, missing role, changed call path, or any
counterexample. In particular, test the other same-tree releases. Never
choose a fixed ordering between the two candidates themselves. Compare
the order inferred from this independent writer anchor against the four
operands only in a final, separately gated test.

This is a within-binary empirical constraint. It does not prove general
Rust linker behavior, compiler metadata, the original source types or
the identity of a second code-generation unit. Keep the earlier strict
comparison separate from any inference. The paired router functions
share no such release anchor. Do not turn this test into a router order.
