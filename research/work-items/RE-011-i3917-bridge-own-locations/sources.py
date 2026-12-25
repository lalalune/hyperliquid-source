"""The matched bridge functions of eight packets with their panicking lines in the files that #115 names.

stage(case, folder) copies the harness of the packet into a small tree beside a link to src/, moves one item of it to a new
file below <folder>/at/ with place(), and returns the manifest, the cargo target and the rustc flags of that packet. Lines and
columns are inputs (read from #115); the statement that ends up there is the one of the matched source.
"""
import os
from pathlib import Path
import re
import shutil

ROOT = Path(__file__).resolve().parents[3] if Path(__file__).resolve().parents[2].name == 'research' else Path('/Users/nubs/hyperliquid-source')
ITEMS = Path('research/work-items')
STD = '--remap-path-prefix={sysroot}/lib/rustlib/src/rust=/rustc/59807616e1fa2540724bfbac14d7976d7e4a3860'


def once(text, what):
    if text.count(what) != 1:
        raise ValueError('%d times: %r' % (text.count(what), what))
    return text.index(what)


def item(text, start):
    """The item that begins with `start`, with the attributes and comments above it, up to its closing brace."""
    a = once(text, start)
    depth = 0
    for b in range(a, len(text)):
        depth += (text[b] == '{') - (text[b] == '}')
        if text[b] == '}' and depth == 0:
            break
    while True:
        above = text.rfind('\n', 0, a - 1) + 1
        if a == 0 or not text[above:a].strip().startswith(('#[', '//')):
            break
        a = above
    return text[a:b + 1]


def place(text, anchors):
    """Put each anchor at (line, column) by adding blank lines and spaces before it; where the text between two anchors has
    too many lines it goes on one line. '¦' in an anchor stands before the character that gets the position."""
    out, now, at = '', 1, 0
    for what, line, column in anchors:
        k = once(text, what.replace('¦', '')) + what.index('¦')
        part = text[at:k]
        if now + part.count('\n') > line:
            part = re.sub(r'\s*\n\s*', ' ', re.sub(r'^\s*//.*$', '', part, flags=re.M))
        begin = part.rfind('\n') + 1
        # natural position: nothing to move but blank lines above the file
        if len(part) - begin == column - 1 and (now == 1 or now + part.count('\n') == line):
            part = '\n' * (line - now - part.count('\n')) + part
        else:
            lines = line - now - part.count('\n')
            if lines < 1 and (part.count('\n') == 0 or len(part) - begin > column - 1):
                raise ValueError('no room before %s' % what)
            part = part.rstrip(' ') + '\n' * lines + ' ' * (column - 1) if lines else part + ' ' * (column - 1 - len(part) + begin)
        out += part
        now, at = line, k
    return out + text[at:] + '\n'


FINALIZE = '''/// The removal under the name of the map; the panic site is the caller's.
trait Discard<K> {
    fn discard(&mut self, key: K);
}
impl Discard<WithdrawalKey> for Signatures {
    #[inline(always)]
    #[track_caller]
    fn discard(&mut self, key: WithdrawalKey) {
        access::discard(self, key)
    }
}
impl Discard<WithdrawalKey> for Votes {
    #[inline(always)]
    #[track_caller]
    fn discard(&mut self, key: WithdrawalKey) {
        calls::votes(self, key, 1, Location::caller());
    }
}

impl Owner {
    #[inline(always)]
    fn is_pending(&self, key: WithdrawalKey, terms: WithdrawalTerms) -> bool {
        match access::terms(&self.withdrawal_signatures, key) {
            Some(pending) => pending.contains(&terms),
            None => false,
        }
    }
    #[inline]
    fn finalize_withdrawal(&mut self, action: &FinalizationAction, signer: &[u8; 20], history: &History, time: &[u8; 12]) -> Result<Option<[u8; 32]>, Failure> {
        let FinalizationAction { nonce, amount, user, destination, hash } = *action;
        if !(amount < bridge::finalized_withdrawal::AMOUNT_LIMIT) {
            return Err(Failure::AmountOutOfRange(amount));
        }
        let validator = validator(history, signer, history.epoch)?;
        let key = WithdrawalKey { user, nonce };
        let terms = WithdrawalTerms { destination, amount };
        if !self.is_pending(key, terms) {
            return Err(Failure::MissingRequest);
        }
        let decision = calls::vote(&mut self.withdrawal_finalized_votes, &key, &hash, &Voter::Validator(validator), history, 1);
        if let Some((key, hash)) = decision {
            self.withdrawal_signatures.discard(key);
            self.withdrawal_finalized_votes.discard(key);
            let _replaced = calls::finish(&mut self.finished_withdrawal_to_time, &key, time);
            return Ok(Some(hash));
        }
        Ok(None)
    }
}
'''


def finalized_withdrawal(tree, plain):
    """batch 16: the two removals after a decided vote, 177:40 and 178:45."""
    p, text = tree.probe('RE-011-node115-bridge-identity-batch-16', 'probe.rs')
    store = item(text, 'impl FinalizationStore for Owner {')
    if plain:
        moved = place(store, [('¦access::discard(&mut self.signatures', 177, 40), ('¦Location::caller()', 178, 45)])
        text = text.replace(store, tree.file('l1/src/bridge2.rs', moved))
    else:  # one method of the owner, with the field names that the readers of #115 print
        moved = place(FINALIZE, [('self.withdrawal_signatures.¦discard(key)', 177, 40), ('self.withdrawal_finalized_votes.¦discard(key)', 178, 45)])
        text = text.replace(store, tree.file('l1/src/bridge2.rs', moved))
        for old, new in (('    signatures: Signatures,\n    votes: Votes,\n    finished: Finished,',
                          '    withdrawal_signatures: Signatures,\n    withdrawal_finalized_votes: Votes,\n    finished_withdrawal_to_time: Finished,'),
                         ('    vote_finalized_withdrawal(owner, action, signer, history, time)', '    owner.finalize_withdrawal(action, signer, history, time)')):
            once(text, old)
            text = text.replace(old, new)
    p.write_text(text)
    return p.parent, '--lib', ['-Cllvm-args=-import-instr-limit=40']


def finalized_set(tree, plain):
    """batch 17: the signatures of older epochs go after a decided set, 385:43."""
    p, text = tree.probe('RE-011-node115-bridge-identity-batch-17', 'probe.rs')
    store = item(text, 'impl SetFinalizationStore for Owner {')
    if plain:
        moved = place(store, [('¦Location::caller()', 385, 43)])
    else:
        moved = store.replace('        calls::signatures(&mut self.signatures, epoch, 1, None, Location::caller());',
                              '        {\n            self.validator_set_signatures.prune(epoch);\n        }')
        moved = '''trait Prune {
    fn prune(&mut self, epoch: u64);
}
impl Prune for Table {
    #[inline(always)]
    #[track_caller]
    fn prune(&mut self, epoch: u64) {
        calls::signatures(self, epoch, 1, None, Location::caller());
    }
}
''' + moved
        moved = place(moved, [('self.validator_set_signatures.¦prune(epoch)', 385, 43)])
    text = text.replace(store, tree.file('l1/src/bridge2.rs', moved))
    if not plain:
        once(text, '    signatures: Table,')
        text = text.replace('    signatures: Table,', '    validator_set_signatures: Table,')
    p.write_text(text)
    return p.parent, '--lib', ['-Cllvm-args=-import-instr-limit=70']


def record_withdrawal(tree, plain):
    """batch 1: the new request is unwrapped at 145:95, the balance at 147:68."""
    p, text = tree.probe('RE-011-node115-bridge-identity-batch-1', 'probe.rs')
    body = item((ROOT / 'src/bridge/src/state.rs').read_text(), 'pub fn record_withdrawal<S: WithdrawalStore>(')
    moved = 'use bridge::state::{WithdrawalStore, BRIDGE2_WITHDRAWAL_BALANCE_BUG_MSG};\n' + body
    moved = place(moved, [('state.insert_request(&key, &request).¦unwrap()', 145, 95), ('.¦expect(BRIDGE2', 147, 68)])
    once(text, 'bridge::state::record_withdrawal(owner')
    text = text.replace('bridge::state::record_withdrawal(owner', 'record_withdrawal(owner')
    p.write_text(text + tree.file('l1/src/bridge2.rs', moved))
    return p.parent, None, []


def agent(tree, plain):
    """batch 3: the contract address of the chain is unwrapped at bridge_request.rs 83:78."""
    p, text = tree.probe('RE-011-node115-bridge-identity-batch-3', 'probe.rs')
    body = item((ROOT / 'src/bridge/src/request.rs').read_text(), 'pub trait AgentRequest {')
    moved = 'use bridge::request::{arb_chain_id_for, BRIDGE_AGENT_SOURCE};\nuse global_constants::ChainDisplay;\n' + body
    moved = place(moved, [('.then_some(&found.address).¦unwrap()', 83, 78)])
    once(text, 'use bridge::request::{AgentRequest, ')
    p.write_text(text.replace('use bridge::request::{AgentRequest, ', 'use bridge::request::{') + tree.file('l1/src/bridge_request.rs', moved))
    return p.parent, '--lib', []


def statistics(tree, plain):
    """statistics-prune: the vote of an expired event ends at 477:60."""
    p, text = tree.probe('RE-011-i3917-bridge-statistics-prune', 'probe.rs')
    step = item(text, 'pub fn prune_expired<const N: usize>(')
    if plain:
        moved = place(step, [('¦steps::finish_votes(', 477, 60)])
    else:
        body = step[step.index('{\n', step.index('context: &mut Context<N>')) + 2:-2]
        body = body.replace('let voters = steps::finish_votes(&mut bridge.votes, &event, active);',
                            'let ready_users = self.eth_id_to_deposit_votes.finish_votes(&event, active);')
        body = body.replace('if let Some(voters) = voters {', 'if let Some(voters) = ready_users {').replace('bridge.', 'self.').replace('&mut self.', '&mut self.')
        moved = '''trait FinishVotes {
    fn finish_votes(&mut self, event: &Event, active: &&BTreeSet<Address>) -> Option<BTreeSet<Address>>;
}
impl FinishVotes for [u64; 9] {
    #[inline(always)]
    #[track_caller]
    fn finish_votes(&mut self, event: &Event, active: &&BTreeSet<Address>) -> Option<BTreeSet<Address>> {
        steps::finish_votes(self, event, active)
    }
}
impl Bridge {
    /// Forget the statistics of validators that left the set, then count the votes of every expired event.
    #[inline(never)]
    pub fn prune_expired<const N: usize>(&mut self, now: &u64, active: &&BTreeSet<Address>, context: &mut Context<N>) {
''' + ''.join('    ' + l + '\n' if l else '\n' for l in body.split('\n')) + '    }\n}'
        moved = place(moved, [('self.eth_id_to_deposit_votes.¦finish_votes(&event', 477, 60)])
        text = text.replace('pub votes: [u64; 9]', 'pub eth_id_to_deposit_votes: [u64; 9]').replace('    prune_expired(bridge, now, active, context)', '    bridge.prune_expired(now, active, context)')
    p.write_text(text.replace(step, tree.file('l1/src/bridge2.rs', moved)))
    return p.parent, '--lib', []


def deposit_finish(tree, plain):
    """deposit-finish: a present row is read at l1_map/entry.rs 60:13, a new one at 64:17; the sum is a quantity of qtys/mod.rs 833:1."""
    p, text = tree.probe('RE-011-i3917-bridge-deposit-finish', 'probe.rs')
    new, found, add = item(text, 'pub fn insert_new<K: Ord, V>'), item(text, 'pub fn get_mut<'), item(text, 'pub mod amount {')
    moved = place(new + '\n' + found, [('                        &rows¦[index].1', 60, 13), ('                &mut rows¦[index].1', 64, 17)])
    text = text.replace(new, tree.file('base/src/l1_map/entry.rs', moved)).replace(found, '')
    inner = add[add.index('{') + 1:-1]
    macro = 'macro_rules! quantity {\n    ($t:ty) => {' + inner.replace('u64', '$t') + '    };\n}\n'
    text = text.replace(add, 'pub mod amount {\n' + tree.file('l1/src/qtys/mod.rs', place(macro + 'quantity!(u64);', [('¦quantity!(u64);', 833, 1)])) + '}')
    p.write_text(text)
    return p.parent, '', ['-Crelocation-model=pie', '-Cllvm-args=-import-instr-limit=40']


def registry(tree, plain):
    """arbitrum-contract-registry: an address is parsed at cid.rs 28:73, an overlay file is read at 39:57 and unwrapped at 39:73."""
    p, text = tree.probe('RE-001-i3917-bridge-arbitrum-contract-registry', 'probe/probe.rs')
    body = item(text, 'pub fn contract_addresses()')
    moved = body.replace('ext::read_json', 'read_json').replace('(&path)', '(&fln)').replace('let path =', 'let fln =')
    moved = place(moved, [('ext::parse_h160(v).¦unwrap()', 28, 73), ('¦read_json(&fln)', 39, 57)])
    line = moved.split('\n')[38]
    if line.index('unwrap()') != 72:
        raise ValueError('39:73')
    p.write_text(text.replace(body, tree.file('base/src/cid.rs', moved)))
    return p.parent, '--lib', ['-Csymbol-mangling-version=v0']


def withdraw3(tree, plain):
    """withdraw3: the reserve and the amount are added by the notional quantity, a macro at qtys/impl_ntl.rs 6:1."""
    p, text = tree.probe('RE-001-i3925-vaults-withdraw3', 'harness/base/src/parts.rs')
    add = item(text, 'pub fn sat_add(a: u64, b: u64) -> u64 {')
    macro = 'macro_rules! quantity {\n    ($t:ty) => {\n' + add.replace('#[track_caller]\n', '').replace('u64', '$t') + '\n    };\n}\n'
    p.write_text(macro + text.replace(add, tree.file('l1/src/qtys/impl_ntl.rs', place('quantity!(u64);', [('¦quantity!(u64);', 6, 1)]))))
    return p.parents[2], '', []


CASES = {'finalized-withdrawal': finalized_withdrawal, 'finalized-set': finalized_set, 'record-withdrawal': record_withdrawal, 'agent': agent,
         'statistics': statistics, 'deposit-finish': deposit_finish, 'registry': registry, 'withdraw3': withdraw3}
# The operand of #115 at each window and offset, and where it leads
SITES = {0x44d7b10: {811: ('l1/src/bridge2.rs', 177, 40), 888: ('l1/src/bridge2.rs', 178, 45)}, 0x44d7f10: {474: ('l1/src/bridge2.rs', 385, 43)},
         0x44d83f0: {264: ('l1/src/bridge2.rs', 145, 95), 296: ('l1/src/bridge2.rs', 147, 68)}, 0x4526e40: {623: ('l1/src/bridge_request.rs', 83, 78)},
         0x5afedf0: {215: ('l1/src/bridge2.rs', 477, 60), 2345: ('l1/src/bridge2.rs', 477, 60)}, 0x5aff7c0: {215: ('l1/src/bridge2.rs', 477, 60), 2345: ('l1/src/bridge2.rs', 477, 60)},
         0x44d6680: {189: ('base/src/l1_map/entry.rs', 60, 13), 722: ('base/src/l1_map/entry.rs', 64, 17), 840: ('l1/src/qtys/mod.rs', 833, 1)},
         0x154d390: {2063: ('base/src/cid.rs', 39, 57), 5251: ('base/src/cid.rs', 39, 73)}, 0x155cd10: {333: ('base/src/cid.rs', 28, 73)},
         0x2c3edb0: {899: ('l1/src/qtys/impl_ntl.rs', 6, 1)}, 0x559e320: {899: ('l1/src/qtys/impl_ntl.rs', 6, 1)}}


# In this case the function had the last unwind record of its object, which LLVM pads to 8 bytes and not to 4
LAST = {'agent'}
AFTER = '''
/// Not in #115: it only comes after the others, so that none of them has the last unwind record.
#[inline(never)]
pub fn last_in_object(x: u64) -> u64 {
    x.rotate_left(7) ^ 0x5a
}
#[used]
static KEEP: fn(u64) -> u64 = last_in_object;
'''


class Tree:
    """<top>/src is a link to the repository's; the packet is copied to the same depth, so that its relative paths hold."""

    def __init__(self, top):
        self.top = Path(top)
        (self.top / ITEMS).mkdir(parents=True)
        (self.top / 'src').symlink_to(ROOT / 'src')

    def probe(self, packet, name):
        here = self.top / ITEMS / packet
        self.root = here / name
        shutil.copytree(ROOT / ITEMS / packet, here, ignore=shutil.ignore_patterns('*.bin', 'records.json', 'offline.log', 'target', 'tests'))
        return here / name, (here / name).read_text()

    def file(self, name, text):
        path = self.top / 'at' / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return 'include!("%s");\n' % path


def stage(case, top, plain=False):
    tree = Tree(top)
    folder, target, flags = CASES[case](tree, plain)
    if case in LAST:
        tree.root.write_text(tree.root.read_text() + AFTER)
    return folder, target, flags + ['--remap-path-prefix=%s/=' % (Path(top) / 'at')]
