"""RE-007 #115. Place the Rust margin deficit list with independent xrefs. MIT."""
import sys
from pathlib import Path

here = Path(__file__).resolve().parent
sys.path.insert(0, str(here.parent / "totals-placement"))
from replay import compare_window, v

# Same growth monomorphization for the initial and per-asset pushes.
sites = [0x3beb7cf, 0x3beb80a, 0x3beb817, 0x446c928, 0x3bebed5,
         0x446c761, 0x446c928, 0x3beb924, 0x3beb92b, 0x3beb932,
         0x3beb943, 0x3bec258, 0x3beb2f3]


if __name__ == "__main__":
    compare_window(*map(Path, sys.argv[1:]), v.WINDOWS[0], sites,
                   ("deficits", 0x3beb390, 0x3beb700))
