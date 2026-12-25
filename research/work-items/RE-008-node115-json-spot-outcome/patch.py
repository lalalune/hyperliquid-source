#!/usr/bin/env python3
"""patch.py SRC: apply this packet's record changes to a staged copy of the vendored-p05 harness sources."""
import sys
from pathlib import Path

CHANGES = {
    # TokenInfo.frozen_users is optional and has no default attribute.
    "trackers.rs": [("    #[serde(default)]\n    pub frozen_users: BTreeSet<User>,", "    pub frozen_users: Option<BTreeSet<User>>,")],
    # The insertion-ordered map of the outcome tracker starts from IndexMap::default().
    "exch.rs": [("SeqMap(IndexMap::with_hasher(S::default()))", "SeqMap(IndexMap::default())")],
    # The deposit vote value is called UserAndUsd in the binary's own error texts.
    "lib.rs": [("Eq, PartialOrd, Ord)] pub struct UserUsd {", "Eq, PartialOrd, Ord)] #[serde(rename = \"UserAndUsd\")] pub struct UserUsd {")],
    # Two users of the withdrawal vote state, as for the other quorum values.
    "records.rs": [("use_it::<DestinationAndUsd>(b);", "use_it::<DestinationAndUsd>(b); use_it::<crate::QuorumStatus<DestinationAndUsd>>(b); "
                    "use_it::<Option<crate::QuorumStatus<DestinationAndUsd>>>(b);")],
}

for name, pairs in CHANGES.items():
    path = Path(sys.argv[1]) / name
    text = path.read_text()
    for old, new in pairs:
        if text.count(old) != 1:
            sys.exit(f"{name}: expected one place to change, found {text.count(old)}")
        text = text.replace(old, new)
    path.write_text(text)
