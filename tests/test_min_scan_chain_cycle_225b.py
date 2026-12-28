import sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
import signal
m=load('min_scan_115')
class T(unittest.TestCase):
 def test_bad(self):
  node=m.KeyRecord(7,1); other=m.KeyRecord(9,2)
  e1=m.ChainEntry(other); e2=m.ChainEntry(other,e1); e1.nxt=e2
  def boom(sig,frm): raise TimeoutError()
  old=signal.signal(signal.SIGALRM,boom); signal.setitimer(signal.ITIMER_REAL,3)
  try:
   with self.assertRaises(ValueError):
    m.match_linear(node,m.LinearQuery(e1))
  finally:
   signal.setitimer(signal.ITIMER_REAL,0); signal.signal(signal.SIGALRM,old)
 def test_ok(self):
  node=m.KeyRecord(7,1)
  self.assertTrue(m.match_linear(node,m.LinearQuery(m.ChainEntry(node))))
  self.assertFalse(m.match_linear(node,m.LinearQuery(m.ChainEntry(m.KeyRecord(9,2)))))
