import signal,sys,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).parent))
from _load import load
m=load('lazy_resolver_115')
class T(unittest.TestCase):
 def test_bad(self):
  chain={'a':{'slot24':None,'next':'b'},'b':{'slot24':None,'next':'a'}}
  def boom(sig,frm):raise TimeoutError('cycle walk did not terminate')
  signal.signal(signal.SIGALRM,boom);signal.setitimer(signal.ITIMER_REAL,2)
  try:
   with self.assertRaises(ValueError):m.chain_depth_to_winner(chain,'a')
  finally:signal.setitimer(signal.ITIMER_REAL,0)
 def test_ok(self):
  chain={'a':{'slot24':None,'next':'b'},'b':{'slot24':lambda n,o:None,'next':None}}
  self.assertEqual(m.chain_depth_to_winner(chain,'a'),1)
  self.assertIsNone(m.chain_depth_to_winner({'a':{'slot24':None,'next':None}},'a'))
