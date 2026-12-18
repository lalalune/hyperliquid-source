"""Keep each reader and its body in the packet for the component that owns it."""
import sys
from visitors import HERE, CASES
sys.path.insert(0, str(HERE.parent/'RE-001-node115-l1-margin-closure'))
from register import register

if __name__ == '__main__':
    for start, (component, name, _, _) in CASES.items():
        register(HERE/component, {start:name+' MessagePack visit_seq over copied bytes'},
                 'node115-l1-history-asset-', component, 'vendored-crates',
                 'rmp-serde', 'dep-vendored-crates-06')
