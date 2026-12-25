import ast, pathlib, unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
src=(ROOT/"research/work-items/RE-004-node115-assets-data-objects/owners.py").read_text()
fn=next(n for n in ast.parse(src).body if isinstance(n,ast.FunctionDef) and n.name=="choose")
ns={}; exec(compile(ast.Module([fn],[]),"owners.py","exec"),ns); choose=ns["choose"]
class T(unittest.TestCase):
 def test_ties(self):
  self.assertEqual(choose({"evm-rpc":1,"exchange":1}),"evm-rpc")
  self.assertEqual(choose({"assets":1,"info-api":1}),"assets")
  self.assertEqual(choose({"exchange":2,"assets":1}),"exchange")
  self.assertEqual(choose({}),"assets")
if __name__=="__main__": unittest.main()
