"""Rewrite the validator loop of model/node/src/node.rs into one named variant (used by experiments.sh)."""
import sys

path, name = sys.argv[1:]
text = open(path).read()
start = text.index('    if state.validators.iter().copied().any(')
end = text.index('    }\n', start) + 6
panic = '        panic!("{CONFIGURATION_ERROR} Home node is disabled: {home}");\n'
ok = 'Ok(u) if u == home'
body = '        if let Ok(user) = l1::resolve(&state.book, &validator) {\n            if user == home {\n        ' + panic + '            }\n        }\n    }\n'
loops = {
    'any_copied': None,
    'any_deref': '    if state.validators.iter().any(|v| { let v = *v; matches!(l1::resolve(&state.book, &v), ' + ok + ') }) {\n' + panic + '    }\n',
    'any_ref': '    if state.validators.iter().any(|v| matches!(l1::resolve(&state.book, v), ' + ok + ')) {\n' + panic + '    }\n',
    'for_deref': '    for validator in state.validators.iter() {\n        let validator = *validator;\n' + body,
    'freeze': None,
    'for_copied': '    for validator in state.validators.iter().copied() {\n' + body,
}
if name == "freeze":
    text = text.replace("pub head: [u64; 0x31e],\n    pub cell: std::sync::atomic::AtomicU64,", "pub head: [u64; 0x31f],")
    assert "0x31e" not in text, "freeze variant did not apply"
    loops[name] = None
if loops[name] is not None:
    text = text[:start] + loops[name] + text[end:]
open(path, 'w').write(text)
