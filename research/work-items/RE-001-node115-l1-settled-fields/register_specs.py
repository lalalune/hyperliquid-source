"""Register five comparisons in their component shards."""
from specs import HERE, CASES, ORACLE, ROOT, sys
sys.path.insert(0,str(ROOT/'research/work-items/RE-001-node115-l1-margin-closure'))
from register import register

if __name__=='__main__':
    for a,(ty,_,_) in CASES.items():
        register(HERE/ty,{a:ty+' MessagePack visit_seq over copied bytes'},
                 'node115-l1-settled-fields-', 'assets' if a==ORACLE or ty=='TokenSpec' else 'exchange', 'vendored-crates',
                 'rmp-serde','dep-vendored-crates-06')
