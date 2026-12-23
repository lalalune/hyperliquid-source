import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


class TestBlockReplaceHashIndex(unittest.TestCase):
    def test_insert_block_retires_replaced_hash(self):
        src = (ROOT / "src/evm-rpc/src/handlers.rs").read_text(encoding="utf-8")
        body = src.split("pub fn insert_block(&mut self, block: RpcBlock) {", 1)[1]
        body = body.split("\n    }", 1)[0]
        self.assertIn("self.hash_to_number.remove(&replaced_hash)", body)
        self.assertLess(
            body.index("remove(&replaced_hash)"),
            body.index("self.hash_to_number.insert(block.hash, block.number)"),
        )


if __name__ == "__main__":
    unittest.main()
