"""RE-001 #3914. Replay same-time deposit quotes against the pinned node."""
from pathlib import Path
import subprocess
import sys
import unittest


class BoleQuote(unittest.TestCase):
    def test_deposit_vectors_and_corruptions(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/verify.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_paired_deposit_paths(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/paired.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_settlement_amount_and_bound(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/settlement.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_single_token_outflows(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/outflow.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_in_place_outflows(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/inline.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_outflow_sequence(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/sequence.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_compiled_caller_and_closure(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/composed.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_nested_and_inline_sequences(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/nested.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_requested_outflow_refusals(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/requested.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_compiled_settlement(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/leg.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_compiled_standalone_quotes(self):
        root = Path(__file__).resolve().parents[1]
        script = root / "research/work-items/RE-001-i3914-bole-quote-115/dual.py"
        subprocess.run([sys.executable, "-B", str(script)], check=True, cwd=root)

    def test_portfolio_limits(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3914-bole-quote-115"
        output = subprocess.check_output([sys.executable, "-B", str(packet / "portfolio.py")], cwd=root)
        self.assertEqual(output, (packet / "portfolio.log").read_bytes())

    def test_portfolio_decimals(self):
        root = Path(__file__).resolve().parents[1]
        packet = root / "research/work-items/RE-001-i3914-bole-quote-115"
        output = subprocess.check_output([sys.executable, "-B", str(packet / "decimals.py")], cwd=root)
        self.assertEqual(output, (packet / "decimals.log").read_bytes())
