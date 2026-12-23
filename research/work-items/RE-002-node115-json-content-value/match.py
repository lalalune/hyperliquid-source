"""match.py OBJROOT [--write] : the comparison of RE-002-node115-hyper-client-objects/match.py on this packet's plan."""
from pathlib import Path
import runpy
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
tool = runpy.run_path(str(HERE.parent / 'RE-002-node115-hyper-client-objects/match.py'), run_name='tool')
tool['main'].__globals__['HERE'] = HERE
tool['main']()
