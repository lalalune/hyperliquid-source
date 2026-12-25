# Follow-up constraints after the split-library test

Two compiled consumer libraries in a common link produce indirect calls to both
openers. Their constructor has 328 bytes. One codegen unit per consumer still
produces indirect calls and aliases the two equal-width routers. A private
router module per client in the *application crate* restores direct calls and
the 326-byte shape. Its separate CGUs satisfy the archive and EVM spacings,
and the former orders the hash-to-transaction router below blocks.
All six drop wrappers are 139 bytes in this build. Treat further refinements
as retrospective. Keep the original controls.

1. Rebuild the private client modules in a separate dependency/scratch root,
   and reverse retention of the two groups. Do not tune compiler metadata.
2. Remove the entire constructor, including its GROUP root. Require the six
   labeled routers to remain in order across separate units.
3. Retain the Writer destructor inside each client module, as suggested by
   the independent route-copy experiment. Check whether the 153-byte
   release shape is restored without disturbing the opener evidence.
4. Also suppress the two hash-specific static root references, leaving
   the application constructor as the only consumer. This is a perturbation
   control only. A compiler decision to specialize or merge here matters.
5. Keep all failures. Check each archive using a single translation from
   blocks and each state group using only the accounts translation, never
   fitting the two withheld fields. Distinguish random agreement under
   suffix sorting from a proof of original names or crate metadata.
