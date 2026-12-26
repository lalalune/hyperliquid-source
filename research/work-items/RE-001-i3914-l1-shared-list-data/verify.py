#!/usr/bin/env python3
"""Check every data record of this packet against node #115, with the checks of RE-002-node115-data-objects-rerun/verify.py.

No build is needed; the node is only read. See that file for what is checked and which changed inputs are refused.
"""
import importlib.util
from pathlib import Path

EXPECTED_OFFLINE_LOG_EXACT = ['$ python3 -B research/work-items/RE-001-i3914-l1-shared-list-data/verify.py', 'OK {"objects": 21, "bytes": 895, "slots": 2, "operands": 21, "got": 0, "pointers": 0, "tables": 6, "cells": 166}', 'controls refused 7 of 7', '$ python3 -B research/work-items/RE-001-i3914-l1-shared-list-data/unwind/register.py --check', '22 of 23 compiled records equal the node after filling; 2 registered here; files reproduce', '$ python3 -B research/work-items/RE-001-i3914-l1-shared-list-data/unwind/register.py --self-test', '38 changed records refused']

def offline_log_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_OFFLINE_LOG_EXACT else 'offline.log'

EXPECTED_BUILDS_TXT_EXACT = ['recipe l1l-ready-rounds', 'recipe l1l-ready-votes', 'recipe l1l-prune-epoch', 'recipe l1l-remove-staking', 'recipe l1l-final-votes', 'recipe l1l-signed-check', 'recipe l1l-hash-add', 'recipe l1l-pending-count', 'recipe l1l-pending-count-b', 'recipe l1l-abci-prune', 'recipe l1l-tracker-json', 'recipe l1l-value-seq', 'recipe l1l-key-json', 'recipe l1l-checkpoint', 'recipe l1l-state-json', 'recipe l1l-extra-agent', 'recipe l1l-tail-remove-staking', 'recipe l1l-tail-prune-epoch', 'recipe l1l-tail-hash-add', 'recipe l1l-tail-pending-count', 'recipe l1l-context-debug', 'recipe l1l-agents', 'recipe l1l-bole-preview', 'recipe l1l-bole-max']

def builds_txt_exact_mismatch(lines):
    return None if list(lines) == EXPECTED_BUILDS_TXT_EXACT else 'builds.txt'

from pathlib import Path as _ExactPath
import json as _exact_json
_exact_dir = _ExactPath(__file__).resolve().parent
if offline_log_exact_mismatch(open(_exact_dir / 'offline.log').read().splitlines()):
    raise AssertionError('offline.log exact mismatch')
if builds_txt_exact_mismatch(open(_exact_dir / 'builds.txt').read().splitlines()):
    raise AssertionError('builds.txt exact mismatch')


HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('rerun_verify', HERE.parent / 'RE-002-node115-data-objects-rerun/verify.py')
checks = importlib.util.module_from_spec(spec)
spec.loader.exec_module(checks)
checks.HERE = HERE
check, controls, Node = checks.check, checks.controls, checks.Node

if __name__ == '__main__':
    checks.main()
