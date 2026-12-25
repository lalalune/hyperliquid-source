"""What belongs to transport, stated by scope (docs/COMPONENTS.md, issue #3911, the mapped inventory). Taken from the shared candidate tool of 2026-12-25.

files    source files of the component, as they occur in panic Locations
roots    types whose module or name puts them in the component. Types that the binary shows only inside roots are added by `own_types`
names    literal names that only this component has (a name also found in a function with evidence for something else is dropped)
shared   types that sit in the component and also in another container: leads
"""
SPEC = {
    'transport': {
        'issue': 3911,
        'files': ['net_utils/src/'],
        'roots': {'AlertConfig': 'limits of net_utils/src/rate_limiter.rs and rw_lock.rs reports', 'NodeIp': 'address newtype of IP admission'},
        'shared': {'FirewallEntry': 'node/src/firewall_ips.rs; the issue lists IP admission under transport'},
        'names': [r'tcp_lz4\w*', r'tcp_traffic\w*', r'lz4_stats\w*', r'ip_semaphore\w*', r'rate_limiter\w*', r'TcpStream\w*', r'TcpListener\w*',
                  r'bucket_limit_mult_threshold', r'ip_rate_limiter\w*'],
    },
}
# Files whose small functions are inlined everywhere: a Location in them says nothing about the function that holds it.
UTILITY = r'(?:base/|global_constants/|l1/src/qtys/|l1/src/asset/|l1/src/wire_qty|l1/src/utils)'
