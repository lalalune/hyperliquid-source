"""Which matched source goes to base/src/u.rs of #115, and how its packet is built."""
P = 'research/work-items/'
U = 'base/src/u.rs'
LIMITED, EVM = P + 'RE-012-node115-transport-limited-decode', P + 'RE-012-node115-transport-evm-decode'
DECODE2 = P + 'RE-012-i3911-transport-limited-decode-wave2'
LOCK2, LOCK3 = (P + f'RE-012-i3911-net-utils-maybe-block-in-place-wave{n}' for n in (2, 3))
TOKIO = P + 'RE-012-i3911-tcp-write-encode-peers/Cargo.toml'  # the Tokio of the builds that call rustc themselves
GREETING = '@RE-012-node115-transport-greeting-decode'
DECODE = [(U, '', 'fn maybe_block_in_place<', {'¦tokio::task::block_in_place(|| f())': (531, 9)})]
LOCK = [(U, '', 'pub fn maybe_block_in_place<', {'¦block_in_place(move || work())': (531, 9)})]


def rlib(packet, want, cfg=()):
    """The packet compiles its library and driver with rustc against Tokio."""
    return dict(copies=[packet], lib=packet + '/lib.rs', crate='blocking', moves={packet + '/lib.rs': LOCK}, want=want, cfg=list(cfg))


BUILDS = {
    'decode-1568': dict(copies=[DECODE2], moves={DECODE2 + '/src/main.rs': DECODE}, manifest=DECODE2 + '/Cargo.toml', after=['--features', 's1568'], want=[0x26ff210]),
    # The packet has 9 codegen units and the net-utils of its time. With the present one the same body comes from 10.
    'decode-2012': dict(copies=[EVM, GREETING], moves={EVM + '/src/main.rs': DECODE}, manifest=EVM + '/Cargo.toml', want=[0x26ff830],
                        edits={EVM + '/Cargo.toml': [('codegen-units = 9', 'codegen-units = 10')]}),
    'decode-1473': dict(copies=[LIMITED, GREETING], moves={LIMITED + '/src/main.rs': DECODE}, manifest=LIMITED + '/Cargo.toml', want=[0x2700010]),
    'lock-wave2': rlib(LOCK2, [0x4e47570, 0x4e483d0, 0x4e49110]),
} | {f'lock-{shape}': rlib(LOCK3, [start], ['--cfg', f'shape_{shape}'])
     for shape, start in ((1447, 0x4e465a0), (1364, 0x4e48760), (1232, 0x4e49490), (1368, 0x4e4a1e0))}
LOCATIONS = ['0x64375a8', '0x649db00']
