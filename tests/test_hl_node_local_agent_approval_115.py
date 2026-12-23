"""Decision-table harness for hl-node Agents::approve on the local chain.

Mirrors the dispatcher's rule (action-dispatch prepare_agent): the chain
is read only for a named extra agent, after the name/account/deadline/
pending checks. Primary approvals and named removals never read it.
"""

import unittest


def old(chain, kind):
    # hl-node before the fix: any local approval refused the block.
    if chain == "local":
        return "block-refused"
    return "applied"


def new(chain, kind, prepare_tag=None):
    if prepare_tag is not None:
        return f"tag:{prepare_tag:#x}"
    if chain == "local" and kind == "extra":
        return "block-refused"
    return "applied"


CASES = [
    # (chain, kind, prepare_tag, expected)
    ("local", "primary", None, "applied"),
    ("local", "remove", None, "applied"),
    ("local", "extra", None, "block-refused"),
    ("local", "extra", 0x57, "tag:0x57"),  # bad name beats the chain read
    ("local", "primary", 0x55, "tag:0x55"),  # has-account beats it too
    ("testnet", "primary", None, "applied"),
    ("testnet", "extra", None, "applied"),
    ("mainnet", "extra", None, "applied"),
]


class LocalAgentApproval(unittest.TestCase):
    def test_new_decision_table(self):
        for chain, kind, tag, expected in CASES:
            self.assertEqual(new(chain, kind, tag), expected, (chain, kind, tag))

    def test_old_refused_primary_and_removal_on_local(self):
        self.assertEqual(old("local", "primary"), "block-refused")
        self.assertEqual(old("local", "remove"), "block-refused")
        self.assertNotEqual(old("local", "primary"), new("local", "primary"))
        self.assertNotEqual(old("local", "remove"), new("local", "remove"))


if __name__ == "__main__":
    unittest.main()
