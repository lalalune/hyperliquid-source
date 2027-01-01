#!/usr/bin/env python3
"""Run the rebuilt hl-node offline and write acceptance.json and runtime-acceptance.log (RR-06, node #115).

usage: record.py BINARY BUILD.json     (from the repository root; the captured node is never run)
BUILD.json holds the measured build and test numbers. Loopback only, about ten seconds.
"""
import json, os, re, shutil, signal, subprocess, sys, tempfile, time, urllib.error, urllib.request
from pathlib import Path

import verify as v

HERE = Path(__file__).resolve().parent
binary, build = Path(sys.argv[1]).resolve(), json.loads(Path(sys.argv[2]).read_text())
root = v.find_repo_root(HERE)
log = []


def say(line):
    log.append(line)
    print(line)


def run(args, cwd):
    r = subprocess.run([binary, *args], cwd=cwd, capture_output=True, text=True, timeout=30, env={'HOME': str(cwd), 'PATH': '/usr/bin:/bin'})
    return r.returncode, r.stdout.strip(), r.stderr.strip()


def comments(path):
    out = subprocess.check_output(['readelf', '-p', '.comment', path], text=True)
    return re.findall(r'^\s*\[\s*[0-9a-f]+\]\s+(.*)$', out, re.M)


def http(port, method, path, body=None):
    req = urllib.request.Request(f'http://127.0.0.1:{port}{path}', data=body, method=method, headers={'Content-Type': 'application/json'})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


class Node:
    def __init__(self, cwd, name):
        self.name, self.out = name, cwd / f'{name}.out'
        self.out_handle = self.out.open('w')
        self.p = subprocess.Popen([binary, *RUN, '--http-bind', '127.0.0.1:0'], cwd=cwd, stdout=self.out_handle, stderr=subprocess.STDOUT,
                                  env={'HOME': str(cwd), 'PATH': '/usr/bin:/bin'})
        for _ in range(300):
            found = re.search(r'serving: bind=127\.0\.0\.1:(\d+)', self.out.read_text())
            if found: break
            if self.p.poll() is not None: self.out_handle.close(); raise SystemExit(self.out.read_text())
            time.sleep(0.05)
        if not found:
            self.p.kill(); self.p.wait(); self.out_handle.close()
            raise SystemExit('node did not report a bind port: ' + self.out.read_text())
        self.port = int(found[1])

    def check(self):
        info = lambda kind, **k: http(self.port, 'POST', '/info', json.dumps({'type': kind, **k}).encode())[0]
        rpc = lambda i, m: {'jsonrpc': '2.0', 'id': i, 'method': m, 'params': []}
        health, self.health = http(self.port, 'GET', '/health')
        evm, body = http(self.port, 'POST', '/evm', json.dumps(rpc(1, 'eth_chainId')).encode())
        batch, _ = http(self.port, 'POST', '/evm', json.dumps([rpc(10, 'eth_chainId'), rpc(11, 'eth_blockNumber')]).encode())
        # Only the header states the size: the node refuses it before a body arrives.
        import socket
        with socket.create_connection(('127.0.0.1', self.port), 10) as s:
            s.sendall(b'POST /evm HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: 2097153\r\n\r\n')
            big = int(s.recv(64).split()[1])
        return {'health_status': health, 'exchange_status': info('exchangeStatus'), 'meta_status': info('meta'),
                'clearinghouse_state_status': info('clearinghouseState', user='0x' + '11' * 20), 'evm_chain_id_status': evm,
                'evm_chain_id_body': body, 'evm_batch_status': batch, 'oversized_evm_status': big}

    def stop(self, row):
        row['shutdown_http_status'] = http(self.port, 'POST', '/shutdown', b'')[0]
        row['exit_code'] = self.p.wait(20)
        self.out_handle.close()
        row['shutdown_line'] = next(l for l in self.out.read_text().split('\n') if 'shutdown complete' in l)
        say(f"{self.name}: " + ' '.join(f'{k}={x}' for k, x in row.items()))
        for line in self.out.read_text().strip().split('\n'): say(f'  {self.name}: {line}')
        return row


tmp = Path(tempfile.mkdtemp(prefix='hl-rr06-'))
RUN = ['--chain', 'Testnet', 'run-non-validator', '--replica-cmds-style', 'recent-actions', '--serve-info', '--serve-evm-rpc', '--data-dir', 'data']
try:
    say('=== RR-06 Integrated Executable Acceptance Run ===')
    say(f'target_sha256={v.TARGET_SHA256}')
    elf = {'target': v.inspect_target_elf(root / v.TARGET_REL), 'rebuilt': v.inspect_target_elf(binary)}
    for key, path in (('target', root / v.TARGET_REL), ('rebuilt', binary)): elf[key]['comments'] = comments(path)
    t, r = elf['target'], elf['rebuilt']
    say(f"rebuilt_sha256={r['sha256']} size={r['size_bytes']} text_bytes={r['text_bytes']}")
    say(' '.join(f'{k}={x}' for k, x in build.items()))
    say(f"dt_needed_rebuilt={r['dt_needed']}")
    say(f"dt_needed_target={t['dt_needed']}")
    elf['dt_needed_matched'] = sorted(set(t['dt_needed']) & set(r['dt_needed']))
    elf['dt_needed_remaining_gap'] = sorted(set(t['dt_needed']) - set(r['dt_needed']))
    elf['compiler_stamp_exact_match'] = t['comments'][0] == r['comments'][0]
    elf['linker_stamp_exact_match'] = t['comments'][1] == r['comments'][1]

    code, version, _ = run(['--version'], tmp)
    say(f'CLI --version: rc={code} out={version}')
    subs = [s for s in v.REQUIRED_SUBCOMMANDS if all(run(['--chain', 'Testnet', s, flag], tmp)[0] == 0 for flag in ('--help', '--version'))]
    say(f'CLI subcommands verified: {len(subs)}/{len(v.REQUIRED_SUBCOMMANDS)} (--help and --version all rc=0)')
    config = tmp / 'override_gossip_config.json'
    good = {'root_node_ips': [{'Ip': '127.0.0.1'}], 'try_new_peers': False, 'chain': 'Testnet', 'reserved_peer_ips': ['127.0.0.2']}
    dry = lambda chain='Testnet', style='recent-actions', extra=(): ['--chain', chain, 'run-non-validator', '--replica-cmds-style', style,
                                                                       '--data-dir', 'dry', '--dry-run', *extra]
    neg = {}
    for name, args, text in (
            ('unknown_flag', dry(extra=['--bogus-unknown-flag']), None), ('invalid_chain', dry('InvalidChain'), None),
            ('invalid_replica_style', dry(style='invalid'), None),
            ('missing_required_abci_fln', ['--chain', 'Testnet', 'translate-abci-state'], None),
            ('malformed_gossip_config', dry(), '{bad'), ('gossip_chain_mismatch', dry('Local'), json.dumps(good))):
        if text: config.write_text(text)
        code, _, err = run(args, tmp)
        config.unlink(missing_ok=True)
        neg[name] = {'returncode': code, 'stderr': err}
        say(f'NEG_CLI {name}: rc={code} err={err}')
    config.write_text(json.dumps(good))
    code, out, _ = run(dry(), tmp)
    config.unlink()
    say(f'DRY_RUN with valid gossip override: rc={code} out={out}')

    one = Node(tmp, 'BOOT_1_INITIAL'); first = one.stop(one.check())
    two = Node(tmp, 'BOOT_2_RESTART'); second = two.stop(two.check())
    three = Node(tmp, 'BOOT_3_SIGKILL'); three.check(); three.p.send_signal(signal.SIGKILL); killed = three.p.wait(20)
    four = Node(tmp, 'BOOT_4_AFTER_SIGKILL'); fourth = four.stop(four.check())
    say(f'BOOT_3_SIGKILL: exit={killed}; native store: ' + ' '.join(sorted(p.name for p in (tmp / 'data/EvmState').iterdir())))
    same = one.health == two.health == three.health == four.health
    victim = sorted((tmp / 'data/checkpoint').iterdir())[-1] / 'lt_hashes.json'
    victim.write_text('{corrupt')
    code, _, err = run(RUN + ['--http-bind', '127.0.0.1:0'], tmp)
    say(f'BOOT_5_CORRUPT_STATE_NEG_CONTROL: exit_code={code} stderr={err}')
    doc = {'packet_id': HERE.name, 'issue': '#3929', 'release_requirement': 'RR-06', 'target_artifact': v.TARGET_REL, 'target_sha256': v.TARGET_SHA256,
           'offline_build': build, 'elf_provenance': elf,
           'cli_and_config': {'version_output': version, 'expected_version': v.EXPECTED_VERSION, 'subcommands_verified': subs,
                              'subcommands_count': len(subs), 'dry_run_ok': 'dry-run ok' in out, 'negative_controls': neg},
           'runtime_lifecycle': {'boot_1_initial': first, 'boot_2_restart': second, 'boot_3_sigkill_exit': killed, 'boot_4_after_sigkill': fourth,
                                 'restart_state_identical': same, 'native_rocksdb_store': (tmp / 'data/EvmState/CURRENT').is_file(),
                                 'corrupt_lt_hashes_exit_code': code},
           'honest_non_claims': {'whole_elf_equivalence': False, 'live_public_network_sync': False}}
finally:
    shutil.rmtree(tmp)
# Run directories differ each time; the log keeps their place only.
text = '\n'.join(log).replace(str(tmp), '<tmp>') + '\n'
(HERE / 'runtime-acceptance.log').write_text(text)
(HERE / 'acceptance.json').write_text(json.dumps(doc, indent=2) + '\n')
