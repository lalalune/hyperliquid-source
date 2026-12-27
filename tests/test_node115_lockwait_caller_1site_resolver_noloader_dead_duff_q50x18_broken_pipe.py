"""Broken-pipe tests for node115-lockwait-caller-1site-resolver-noloader-dead-duff-q50x18: stdout print/write with no
BrokenPipeError handling tracebacks (exit 1) when piped into an
early-closing reader. Entrypoint now catches BrokenPipeError,
dup2s /dev/null over stdout, exits 141 (128+SIGPIPE). Tests
extract the actual handler and reproduce both behaviours;
positive control: normal output/exit unchanged."""
import ast, json, os, subprocess, sys, unittest
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
TOOL=ROOT/"tools"/"node115_lockwait_caller_1site_resolver_noloader_dead_duff_q50x18.py"
PAYLOAD={"x":"y"*200000}
PRINT_LINE="print(json.dumps(PAYLOAD)); sys.stdout.flush()"
def handler_source():
    src=TOOL.read_text(encoding="utf-8"); tree=ast.parse(src)
    for node in tree.body:
        if isinstance(node,ast.If) and "__main__" in (ast.get_source_segment(src,node.test) or ""):
            for sub in ast.walk(node):
                if isinstance(sub,ast.ExceptHandler) and isinstance(sub.type,ast.Name) and sub.type.id=="BrokenPipeError":
                    return "\n".join(ast.unparse(s) for s in sub.body)
    raise AssertionError("no BrokenPipeError handler in entrypoint")
def program(with_handler):
    lines=["import json, os, sys","PAYLOAD={'x':'y'*200000}"]
    if with_handler:
        lines+=["try:","    "+PRINT_LINE,"except BrokenPipeError:"]
        lines+=["    "+ln if ln.strip() else ln for ln in handler_source().splitlines()]
    else: lines.append(PRINT_LINE)
    return "\n".join(lines)+"\n"
def run_broken_pipe(code):
    r,w=os.pipe(); os.close(r)
    try: proc=subprocess.Popen([sys.executable,"-c",code],stdout=w,stderr=subprocess.PIPE,text=True)
    finally: os.close(w)
    _,err=proc.communicate(timeout=60); return proc.returncode,err
class BrokenPipeTests(unittest.TestCase):
    def test_handler_present(self):
        h=handler_source()
        self.assertIn("os.dup2",h); self.assertIn("os.devnull",h); self.assertIn("SystemExit(141)",h)
    def test_broken_pipe_exits_141_without_traceback(self):
        code,err=run_broken_pipe(program(True))
        self.assertEqual(code,141); self.assertNotIn("Traceback",err); self.assertNotIn("BrokenPipeError",err)
    def test_unhandled_version_tracebacks(self):
        code,err=run_broken_pipe(program(False))
        self.assertNotEqual(code,141); self.assertIn("BrokenPipeError",err)
    def test_normal_output_unchanged_positive_control(self):
        p=subprocess.run([sys.executable,"-c",program(True)],capture_output=True,text=True,timeout=60)
        self.assertEqual(p.returncode,0); self.assertEqual(json.loads(p.stdout),PAYLOAD); self.assertEqual(p.stderr,"")
if __name__=="__main__": unittest.main()
