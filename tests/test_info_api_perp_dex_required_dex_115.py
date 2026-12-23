"""perpDexLimits/perpDexStatus require `dex` (node #115 `dex: String`,
no default, src/hl-node/src/info_request.rs); the info-api handler
must not treat it as meta's optional dex and answer a missing/null
dex for the empty dex with a 200."""

import pathlib
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
HANDLER = (ROOT / "src/info-api/src/handler.rs").read_text()


class PerpDexRequiredDexTest(unittest.TestCase):
    def test_dispatch_and_validation_require_dex(self):
        # Both dispatch arms and the router's pre-handler validation
        # extract dex as a required string.
        self.assertEqual(
            HANDLER.count('extract_required_string_field(body, "dex")'), 3
        )
        self.assertIn("PerpDexLimits | PerpDexStatus => {", HANDLER)
        self.assertNotIn(
            "Meta | PerpsAtOpenInterestCap | PerpDexLimits | PerpDexStatus",
            HANDLER,
        )


if __name__ == "__main__":
    unittest.main()
