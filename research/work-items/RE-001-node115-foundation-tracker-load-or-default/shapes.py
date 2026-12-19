"""Rebuild error-route shapes of load_or_default and print the 0x57d1dc0 comparison of each (shapes.log).

    python3 -B research/work-items/RE-001-node115-foundation-tracker-load-or-default/shapes.py NAME...

Run from the repository root. Each shape replaces the fallback in base/src/file_mod_time_tracker.rs, builds with
compare.py into work/tld-shape-NAME (removed afterwards) and restores the file. Static only; nothing is executed.
"""
import subprocess, sys, re, shutil
from pathlib import Path
p = Path('research/work-items/RE-001-node115-foundation-tracker-load-or-default')
src = p / 'base/src/file_mod_time_tracker.rs'
orig = src.read_text()
REP = "report(LogFields::default(), format_args!(\"{}\", LimitedDisplay(format_args!(\n                \"could not load file, using default value. Error: {error}\"))));"
START = orig.index('        // Built before the load') if '// Built before the load' in orig else orig.index('        Self::load(file.path).unwrap_or_else')
OLD_CLOSURE = orig[START:orig.index('    #[track_caller]\n    pub fn load(')]
EPOCH = 'NaiveDateTime::default()'
V = {
 'match': f"""        match Self::load(file.path) {{
            Ok(t) => t,
            Err(error) => {{
                {REP}
                Self {{ path: copy, value: default(), checks: Cadence::new(5.0), error: Some(error), modified: {EPOCH} }}
            }}
        }}
    }}

""",
 'checksfirst': f"""        Self::load(file.path).unwrap_or_else(|error| {{
            let checks = Cadence::new(5.0);
            {REP}
            Self {{ path: copy, value: default(), checks, error: Some(error), modified: {EPOCH} }}
        }})
    }}

""",
 'valuefirst': f"""        Self::load(file.path).unwrap_or_else(|error| {{
            let value = default();
            {REP}
            Self {{ path: copy, value, checks: Cadence::new(5.0), error: Some(error), modified: {EPOCH} }}
        }})
    }}

""",
 'update': f"""        Self::load(file.path).unwrap_or_else(|error| {{
            {REP}
            let base = Self {{ path: String::new(), value: default(), checks: Cadence::new(5.0), error: None, modified: {EPOCH} }};
            Self {{ path: copy, error: Some(error), ..base }}
        }})
    }}

""",
 'tuple': f"""        Self::load(file.path).unwrap_or_else(|error| {{
            {REP}
            let (path, checks) = (copy, Cadence::new(5.0));
            Self {{ path, value: default(), checks, error: Some(error), modified: {EPOCH} }}
        }})
    }}

""",
 'errlet': f"""        Self::load(file.path).unwrap_or_else(|error| {{
            {REP}
            let error = Some(error);
            Self {{ path: copy, value: default(), checks: Cadence::new(5.0), error, modified: {EPOCH} }}
        }})
    }}

""",
 'mutset': f"""        Self::load(file.path).unwrap_or_else(|error| {{
            {REP}
            let mut t = Self {{ path: copy, value: default(), checks: Cadence::new(5.0), error: None, modified: {EPOCH} }};
            t.error = Some(error);
            t
        }})
    }}

""",
 'okor': f"""        match Self::load(file.path) {{
            Ok(t) => return t,
            Err(error) => {{
                {REP}
                return Self {{ path: copy, value: default(), checks: Cadence::new(5.0), error: Some(error), modified: {EPOCH} }};
            }}
        }}
    }}

""",
 'capchecks': f"""        let checks = Cadence::new(5.0);
        Self::load(file.path).unwrap_or_else(move |error| {{
            {REP}
            Self {{ path: copy, value: default(), checks, error: Some(error), modified: {EPOCH} }}
        }})
    }}

""",
 'caperr2': f"""        let fallback = |error: anyhow::Error| Self {{ path: copy, value: default(), checks: Cadence::new(5.0), error: Some(error), modified: {EPOCH} }};
        Self::load(file.path).unwrap_or_else(|error| {{
            {REP}
            fallback(error)
        }})
    }}

""",
 'mapor': f"""        Self::load(file.path).map_err(|error| {{
            {REP}
            error
        }}).unwrap_or_else(|error| Self {{ path: copy, value: default(), checks: Cadence::new(5.0), error: Some(error), modified: {EPOCH} }})
    }}

""",
}
try:
    for name in sys.argv[1:]:
        src.write_text(orig.replace(OLD_CLOSURE, V[name]))
        w = Path(f'work/tld-shape-{name}')
        if w.exists(): shutil.rmtree(w)
        r = subprocess.run(['python3', '-B', str(p / 'compare.py'), str(w)], capture_output=True, text=True)
        out = r.stdout.split('\n0x57d2200')[0]
        print('=====', name, 'rc', r.returncode)
        print(out if r.returncode == 0 else r.stderr[-3000:])
        sys.stdout.flush()
        shutil.rmtree(w, ignore_errors=True)
finally:
    src.write_text(orig)
