"""Write the four Rust sources of RE-009-i3923-abci-slot-batch to a folder. Nothing is compiled here.

Its build() writes linked.rs and allocator.rs before the first command, which is where this stops. The two row files
get the edits of configure() in RE-009-i3923-abci-lthash-arc-link/scan.py. verify.py checks all four digests.
"""
from contextlib import nullcontext
from pathlib import Path
import sys
from types import SimpleNamespace

OUT, ITEMS = Path(sys.argv.pop()).resolve(), Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ITEMS / 'RE-009-i3923-abci-slot-batch'))
import build as batch  # noqa: E402
import revm  # noqa: E402
import scan  # noqa: E402


class Written(Exception):
    pass


def stop(*args, **kwargs):
    raise Written


revm.TemporaryDirectory = lambda **kwargs: nullcontext(str(OUT))
revm.crates = lambda folder: None
revm.sp = SimpleNamespace(run=stop)
try:
    revm.build(None, None, batch, True, batch)
except Written:
    pass
for name in ('rows.rs', 'rowerror.rs'):
    text = (scan.SCAN / name).read_text().replace('pub struct SlotKey', '#[derive(Clone)]\npub struct SlotKey')
    if name == 'rowerror.rs':
        text = text.replace('#[inline(never)]', '')
    (OUT / name).write_text(text)
