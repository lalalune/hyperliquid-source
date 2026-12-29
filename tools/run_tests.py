#!/usr/bin/env python3
"""Run the complete flat test file set with fresh imports for every file.

Some tests retain full captured images in module globals. Sequential children
release that memory after each file without changing any tests or suppressing
their ordinary unittest output. Packages need a separate discovery design;
refuse them instead of silently omitting their tests or load_tests hooks.
"""
import argparse
import ast
import os
import fnmatch
from pathlib import Path
import re
import subprocess
import sys
import unicodedata


VALID_MODULE = re.compile(r'[_a-z]\w*\.py$', re.IGNORECASE)


def _is_test_name(name):
    # VALID_MODULE admits uppercase stems, but fnmatch.fnmatch applies
    # os.path.normcase, so 'test*.py' silently omits Test_*.py on POSIX
    # while including it on Windows. Match the stem case explicitly.
    return bool(VALID_MODULE.match(name)
                and fnmatch.fnmatchcase(name, '[Tt][Ee][Ss][Tt]*.py'))


def _is_test_spelling(name):
    # A test spelling whose stem is a valid module name but whose extension
    # is not the canonical '.py' (test_a.PY): discovery patterns are
    # case-sensitive on POSIX, so it used to be omitted silently instead
    # of refused.
    return bool(name.lower().endswith('.py')
                and VALID_MODULE.match(name[:-3] + '.py')
                and fnmatch.fnmatchcase(name.lower(), 'test*.py'))


def _start_directory(start):
    if isinstance(start, bytes) or not isinstance(start, (str, os.PathLike)):
        raise ValueError('test start directory does not exist: ' + repr(start))
    start = Path(start).resolve()
    if not start.is_dir():
        raise ValueError('test start directory does not exist: ' + str(start))
    return start


def test_files(start):
    """The complete flat inventory, read through one validated identity.

    Every test-spelled entry must be one regular file directly in the start
    directory, under its one canonical name: a dangling symlink, directory
    or FIFO named test_*.py, a hardlink/symlink alias of another inventory
    file, a symlink escaping the directory, a case/normalization respelling
    of another name, and a non-canonical extension spelling are refused
    instead of silently omitted, run twice, or attested under a name that
    is not the file that runs. Helper spellings that are not valid module
    names (test-with-dash.py) stay undiscovered, as before.
    """
    start = _start_directory(start)
    matching = []
    identities = {}
    spellings = {}
    try:
        entries = sorted(start.rglob('*'))
    except OSError as error:
        raise ValueError('test inventory cannot be read: ' + str(error)) from error
    for path in entries:
        if path.name == '__init__.py':
            raise ValueError('isolated discovery requires a flat test directory, without packages')
        if path.is_symlink() and path.is_dir():
            raise ValueError('isolated discovery requires a flat test directory, '
                             'without symlinked directories: ' + str(path))
        if not _is_test_spelling(path.name):
            continue
        if path.parent != start:
            raise ValueError('isolated discovery requires a flat test directory, without nested tests')
        if not _is_test_name(path.name):
            raise ValueError('test file name is not the canonical spelling: ' + path.name)
        if not path.is_file():
            raise ValueError('test file is not a regular file: ' + path.name)
        if path.resolve().parent != start:
            raise ValueError('test file escapes its directory: ' + path.name)
        stat = path.stat()
        identity = (stat.st_dev, stat.st_ino)
        if identity in identities:
            raise ValueError('test file duplicates ' + identities[identity]
                             + ' under a second name: ' + path.name)
        identities[identity] = path.name
        spelling = unicodedata.normalize('NFC', path.name).casefold()
        if spelling in spellings:
            raise ValueError('test file respells ' + spellings[spelling]
                             + ': ' + path.name)
        spellings[spelling] = path.name
        matching.append(path)
    return sorted(matching)


def _main_guard(test):
    """True/False when `test` is the __main__ guard (or its negation)."""
    if not (isinstance(test, ast.Compare) and len(test.ops) == 1):
        return None
    left, op, right = test.left, test.ops[0], test.comparators[0]
    def is_name(node):
        return isinstance(node, ast.Name) and node.id == '__name__'
    def is_main(node):
        return isinstance(node, ast.Constant) and node.value == '__main__'
    if isinstance(op, (ast.Eq, ast.NotEq)) and (
            (is_name(left) and is_main(right)) or (is_main(left) and is_name(right))):
        return isinstance(op, ast.Eq)
    if isinstance(op, (ast.In, ast.NotIn)) and is_name(left) and isinstance(
            right, (ast.Tuple, ast.List, ast.Set)) and any(
            is_main(element) for element in right.elts):
        return isinstance(op, ast.In)
    return None


def _module_nodes(body):
    """Module-namespace statements, through import-time suites.

    Definitions under a module-level if/try/with/for are still module
    namespace when the file is imported, so classification must see them;
    definitions under the __main__ guard or TYPE_CHECKING are not, so only
    their else branch is import-time.
    """
    for node in body:
        yield node
        if isinstance(node, ast.If):
            guard = _main_guard(node.test)
            type_checking = (isinstance(node.test, ast.Name)
                             and node.test.id == 'TYPE_CHECKING') or (
                                 isinstance(node.test, ast.Attribute)
                                 and node.test.attr == 'TYPE_CHECKING')
            if guard is True or type_checking:
                yield from _module_nodes(node.orelse)
            elif guard is False:
                yield from _module_nodes(node.body)
            else:
                yield from _module_nodes(node.body)
                yield from _module_nodes(node.orelse)
        elif isinstance(node, (ast.Try, getattr(ast, 'TryStar', ast.Try))):
            yield from _module_nodes(node.body)
            for handler in node.handlers:
                yield from _module_nodes(handler.body)
            yield from _module_nodes(node.orelse)
            yield from _module_nodes(node.finalbody)
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            yield from _module_nodes(node.body)
        elif isinstance(node, (ast.For, ast.AsyncFor, ast.While)):
            yield from _module_nodes(node.body)
            yield from _module_nodes(node.orelse)


def _assigned_names(node):
    names = []
    targets = node.targets if isinstance(node, ast.Assign) else [node.target]
    for target in targets:
        for child in ast.walk(target):
            if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                names.append(child.id)
    return names


def _callable_ish(node):
    return isinstance(node, (ast.Lambda, ast.Name, ast.Attribute,
                             ast.Call, ast.Subscript))


def _paired_unpack(target, value):
    """Yield (name, value) pairs statically known from an unpack.

    Handles nested tuple/list targets and a starred element: names
    before the star pair from the front, names after it from the back,
    and the starred name itself binds a list, never a callable.
    """
    if isinstance(target, ast.Name):
        yield target.id, value
        return
    if not isinstance(target, (ast.Tuple, ast.List)):
        return
    if not isinstance(value, (ast.Tuple, ast.List)):
        return
    elts, values = target.elts, value.elts
    starred = [i for i, e in enumerate(elts) if isinstance(e, ast.Starred)]
    if not starred:
        if len(elts) != len(values):
            return
        pairs = zip(elts, values)
    else:
        i = starred[0]
        tail = len(elts) - i - 1
        if len(values) < len(elts) - 1:
            return
        pairs = list(zip(elts[:i], values[:i]))
        if tail:
            pairs += list(zip(elts[i + 1:], values[len(values) - tail:]))
    for sub_target, sub_value in pairs:
        yield from _paired_unpack(sub_target, sub_value)


def _unpacks_test_callable(node):
    """True for ``test_x, other = check, 1`` style tuple unpacking.

    The paired element must be callable-ish, so a data-only unpack
    (``test_data, other = 1, 2``) does not reroute a unittest file.
    Nested and starred targets pair where statically known.
    """
    if not isinstance(node, ast.Assign):
        return False
    return any(
        (name.startswith('test_') or name.startswith('Test'))
        and _callable_ish(value)
        for target in node.targets
        for name, value in _paired_unpack(target, node.value))


def _walrus_test_callable(node):
    """True when a walrus anywhere in the statement value binds a
    ``test_*``/``Test*`` name to a callable-ish value, e.g.
    ``x = (test_x := check)`` as well as a bare ``(test_x := check)``.
    """
    value = getattr(node, 'value', None)
    if value is None:
        return False
    return any(
        isinstance(child, ast.NamedExpr)
        and isinstance(child.target, ast.Name)
        and (child.target.id.startswith('test_')
             or child.target.id.startswith('Test'))
        and _callable_ish(child.value)
        for child in ast.walk(value))

def test_command(python, start, path):
    """Keep unittest isolation while admitting function and script test suites.

    The file is classified through one validated reader: the interpreter
    command and the inventory identity (one regular test file directly in
    the start directory, under the name that will run) are exact, the
    source is parsed as bytes so its coding cookie is honoured, and the
    route is decided from the whole module namespace -- definitions nested
    in import-time suites, imported or assigned test callables, and
    TestCase bases that really come from unittest. A fake ``Fake.TestCase``
    base or a definition unittest discovery cannot see no longer routes to
    a discovery run that finds nothing.
    """
    if (not isinstance(python, (list, tuple)) or not python
            or not all(isinstance(part, str) and part for part in python)):
        raise ValueError('python command is not a non-empty list of strings')
    python = list(python)
    start = _start_directory(start)
    if path is None:
        return [*python, '-m', 'unittest', 'discover', '-s', str(start),
                '-p', 'test*.py', '-v']
    if isinstance(path, bytes) or not isinstance(path, (str, os.PathLike)):
        raise ValueError('test file is not a path: ' + repr(path))
    candidate = start / Path(path).name
    if (not _is_test_name(candidate.name) or not candidate.is_file()
            or candidate.resolve().parent != start
            or Path(path).resolve().parent != start):
        raise ValueError('test file is not in the test inventory: ' + str(path))
    try:
        tree = ast.parse(candidate.read_bytes())
    except (SyntaxError, UnicodeError, ValueError):
        tree = None  # Let normal discovery report the original import error.
    except OSError as error:
        raise ValueError('test file cannot be read: ' + candidate.name) from error
    if tree is not None:
        nodes = list(_module_nodes(tree.body))
        module_aliases, case_aliases, testcase_names = set(), set(), set()
        for node in nodes:
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == 'unittest':
                        module_aliases.add(alias.asname or 'unittest')
                    elif alias.name == 'unittest.case' and alias.asname:
                        case_aliases.add(alias.asname)
                    elif alias.name.startswith('unittest.'):
                        # `import unittest.case` still binds `unittest`.
                        module_aliases.add('unittest')
            elif isinstance(node, ast.ImportFrom):
                for alias in node.names:
                    if node.module == 'unittest' and alias.name == 'TestCase':
                        testcase_names.add(alias.asname or 'TestCase')
                    elif node.module == 'unittest' and alias.name == 'case':
                        case_aliases.add(alias.asname or 'case')
                    elif node.module == 'unittest' and alias.name == '*':
                        testcase_names.add('TestCase')
                    elif node.module == 'unittest.case' and alias.name in (
                            'TestCase', '*'):
                        testcase_names.add(alias.asname or 'TestCase')
            elif isinstance(node, (ast.Assign, ast.AnnAssign)):
                # A later rebinding shadows the imported identity.
                for name in _assigned_names(node):
                    module_aliases.discard(name)
                    case_aliases.discard(name)
                    testcase_names.discard(name)
            elif isinstance(node, (ast.ClassDef, ast.FunctionDef,
                                   ast.AsyncFunctionDef)):
                module_aliases.discard(node.name)
                case_aliases.discard(node.name)
                testcase_names.discard(node.name)
        def is_testcase_base(base):
            if isinstance(base, ast.Name):
                return base.id in testcase_names
            if not (isinstance(base, ast.Attribute) and base.attr == 'TestCase'):
                return False
            owner = base.value
            if isinstance(owner, ast.Name):
                return owner.id in module_aliases or owner.id in case_aliases
            return (isinstance(owner, ast.Attribute) and owner.attr == 'case'
                    and isinstance(owner.value, ast.Name)
                    and owner.value.id in module_aliases)
        def has_test_methods(node):
            return any(
                (isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
                 and child.name.startswith('test_'))
                or (isinstance(child, (ast.Assign, ast.AnnAssign))
                    and any(name.startswith('test_')
                            for name in _assigned_names(child)))
                for child in node.body)
        classes = [node for node in nodes if isinstance(node, ast.ClassDef)]
        functions = any(
            _unpacks_test_callable(node)
            or _walrus_test_callable(node)
            or (isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
                and node.name.startswith('test_'))
            or (isinstance(node, ast.ImportFrom)
                and any((alias.asname or alias.name).startswith('test_')
                        for alias in node.names))
            or (isinstance(node, (ast.Assign, ast.AnnAssign))
                and isinstance(node.value, (ast.Lambda, ast.Name,
                                            ast.Attribute, ast.Call,
                                            ast.Subscript))
                and any(name.startswith('test_') or name.startswith('Test')
                        for name in _assigned_names(node)))
            for node in nodes)
        pytest_classes = any(node.name.startswith('Test')
                             and not any(is_testcase_base(base)
                                         for base in node.bases)
                             for node in classes)
        plain_classes = any(
            not node.name.startswith('Test')
            and not any(is_testcase_base(base) for base in node.bases)
            and has_test_methods(node)
            for node in classes)
        if functions or pytest_classes or plain_classes:
            return [*python, '-m', 'pytest', '-q',
                *(['-o', 'python_classes=*'] if plain_classes else []),
                str(candidate)]
        methods = any(has_test_methods(node) for node in classes)
        unittest_classes = any(any(is_testcase_base(base) for base in node.bases)
                               for node in classes)
        module_checks = any(
            isinstance(node, (ast.For, ast.While))
            or (isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                and ((isinstance(node.value.func, ast.Name)
                      and node.value.func.id == 'check')
                     or (isinstance(node.value.func, ast.Attribute)
                         and isinstance(node.value.func.value, ast.Name)
                         and node.value.func.value.id == 'sys'
                         and node.value.func.attr == 'exit')))
            for node in nodes)
        script = any(isinstance(node, ast.If) and _main_guard(node.test)
                     for node in nodes)
        if not methods and (script or any(isinstance(node, ast.Assert)
                                          for node in nodes)
                            or (module_checks and not unittest_classes)):
            return [*python, str(candidate)]
    return [*python, '-m', 'unittest', 'discover', '-s', str(start),
            '-p', candidate.name, '-v']


def select_files(files, shard=None, only=None):
    """Return one deterministic slice of the suite, or the named files only.

    The union of all N shards is exactly the full inventory. An unknown name in
    `only` is an error, so a typo cannot pass as an empty run. The shard is
    one exact I/N pair and `only` one exact list of names: a bool, float,
    string or out-of-range shard used to slice a partition that overlapped
    another shard or silently selected nothing.
    """
    if (not isinstance(files, (list, tuple))
            or not all(isinstance(path, Path) for path in files)
            or len({path.name for path in files}) != len(files)):
        raise ValueError('test inventory is not a list of uniquely named files')
    files = list(files)
    if only is not None:
        if not isinstance(only, (list, tuple)) or not all(
                isinstance(name, (str, os.PathLike))
                and not isinstance(name, bytes) and Path(name).name
                for name in only):
            raise ValueError('only selection is not a list of file names')
        names = {path.name: path for path in files}
        missing = sorted(name for name in only if Path(name).name not in names)
        if missing:
            raise ValueError('not in the test inventory: ' + ', '.join(missing))
        files = [names[name] for name in sorted({Path(name).name for name in only})]
    if shard is not None:
        if (not isinstance(shard, (list, tuple)) or len(shard) != 2
                or not all(type(part) is int for part in shard)
                or not 1 <= shard[0] <= shard[1]):
            raise ValueError('shard must be I/N with 1 <= I <= N')
        index, count = shard
        files = files[index - 1::count]
    return files


def parse_shard(text):
    # One canonical ASCII spelling: unicode digits, leading zeros and
    # unbounded magnitudes are not the I/N the help text promises.
    match = re.fullmatch(r'([0-9]+)/([0-9]+)', text) if isinstance(text, str) else None
    if match and all(len(part) <= 10 and (len(part) == 1 or part[0] != '0')
                     for part in match.groups()):
        index, count = map(int, match.groups())
        if 1 <= index <= count:
            return index, count
    raise argparse.ArgumentTypeError('use I/N with 1 <= I <= N, for example 3/16')


def run(start, shard=None, only=None):
    files = select_files(test_files(start), shard, only)
    if not files and (shard is not None or only is not None):
        print('Isolated unittest discovery: no files selected.', file=sys.stderr, flush=True)
        return 0
    # The stdlib helper also preserves -O/-B/-W/-X, as for multiprocessing.
    python = [sys.executable, *subprocess._args_from_interpreter_flags()]
    failed = []
    # Even an empty directory keeps this interpreter's standard unittest result.
    for ordinal, path in enumerate(files or [None], 1):
        if path is not None:
            print(f'\n[{ordinal}/{len(files)}] {path.name}', file=sys.stderr, flush=True)
        try:
            command = test_command(python, start, path)
        except (OSError, ValueError) as error:
            # One unreadable or vanished file is a failed file, not a
            # reason to abandon the rest of the inventory unattempted.
            print(f'Could not classify unittest child: {error}', file=sys.stderr, flush=True)
            failed.append(path.name if path is not None else str(start))
            continue
        try:
            env = dict(os.environ, PYTEST_DISABLE_PLUGIN_AUTOLOAD='1')
            child = subprocess.Popen(command, env=env)
            try:
                returncode = child.wait()
            except BaseException:
                # Unlike Popen's special KeyboardInterrupt context exit, this
                # explicitly reaps the child even for a parent-only interrupt.
                child.kill()
                child.wait()
                raise
        except OSError as error:
            print(f'Could not start unittest child: {error}', file=sys.stderr, flush=True)
            failed.append(path.name if path is not None else str(start))
        else:
            if returncode:
                print(f'Unittest child exited with status {returncode}',
                      file=sys.stderr, flush=True)
                failed.append(path.name if path is not None else str(start))
    print(f'\nIsolated unittest discovery: {len(files)} files attempted; {len(failed)} failed.',
          file=sys.stderr, flush=True)
    for name in failed:
        print(f'FAILED FILE: {name}', file=sys.stderr, flush=True)
    return int(bool(failed))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('start_directory', nargs='?', type=Path, default=Path('tests'))
    parser.add_argument('--shard', type=parse_shard, metavar='I/N',
                        help='run every Nth file starting at the Ith, so N runs cover the suite')
    parser.add_argument('--only', nargs='*', metavar='FILE',
                        help='run only these files from the start directory')
    args = parser.parse_args(argv)
    try:
        return run(args.start_directory, args.shard, args.only)
    except ValueError as error:
        parser.error(str(error))
    except KeyboardInterrupt:
        print('\nInterrupted; unittest inventory is incomplete.', file=sys.stderr, flush=True)
        return 130


if __name__ == '__main__':
    raise SystemExit(main())
