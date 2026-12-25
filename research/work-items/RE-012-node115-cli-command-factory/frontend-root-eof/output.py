"""Compile only the reconstructed root help and error arms. No command execution."""
import hashlib
from pathlib import Path
import subprocess as sp

d = Path("work/root3927str")
main = Path("src/hl-node/src/main.rs").read_text()
start = main.index("fn main() -> ExitCode {")
skip = main.index("        Ok(CliAction::CommandHelp",start)
resume = main.index("        Err(CliError::MissingSubcommand)",skip)
end = main.index("\n}",resume) + 2
source = ("use std::process::ExitCode; use hl_node::cli::*;\n" + main[start:skip]
          + '        Ok(_) => panic!("unexpected action"),\n' + main[resume:end])
(d/"root.rs").write_text(source)
exe = d/"root-output"
sp.run(["rustc","--edition=2024","-L","dependency=work/runtime/debug/deps",
        "@"+str(d/"extern"),"--extern","hl_node="+str(d/"libhl_node.rlib"),
        d/"root.rs","-o",exe],check=True)
explicit = sp.run([exe,"--help"],capture_output=True,check=True)
assert explicit.stdout and not explicit.stderr
print("help bytes",len(explicit.stdout),"sha256",hashlib.sha256(explicit.stdout).hexdigest())
misses = 0
for args in [[],["--chain=Local"],["--key"],["--chain"],["--key","--"],
             ["--chain=Local","--key"],["--chain","--key"],["--key","--chain","--"]]:
    result = sp.run([exe,*args],capture_output=True)
    matches = result.stderr == explicit.stdout
    print(args,"exit",result.returncode,"stdout",len(result.stdout),
          "stderr",len(result.stderr),"help",matches)
    misses += int(result.returncode != 2 or bool(result.stdout) or not matches)
print("mismatches",misses,"of 8")
assert misses == 0
