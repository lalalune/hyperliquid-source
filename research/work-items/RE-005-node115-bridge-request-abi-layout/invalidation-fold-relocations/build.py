"""Build the existing MIT fold harness in a fresh directory per invocation."""
import json
import sys
from pathlib import Path

packet = Path(__file__).resolve().parents[2] / "RE-009-i3923-bridge-message-token-fold-115"
sys.path.insert(0, str(packet))
import verify

built = verify.build()
name, = [key for key in built if "IntoIter" in key and "v_from" in key and "4fold" in key]
body, rels = built[name]
print(json.dumps([name, body.hex(), rels], sort_keys=True))
