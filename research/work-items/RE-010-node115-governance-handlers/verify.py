#!/usr/bin/env python3
"""RE-010. Check central arms 49/50 and selected proposal, supply, stake and vote paths on node #115."""
import argparse
import importlib.util
import json
from pathlib import Path
import shutil
import struct
import subprocess
from tempfile import TemporaryDirectory

import capstone

HERE = Path(__file__).resolve().parent
BASE = HERE.parent / 'RE-010-node115-account-wrappers'
CORE = HERE.parent / 'RE-010-node115-governance-vote-source'
spec = importlib.util.spec_from_file_location('account_wrappers', BASE / 'verify.py')
wrappers = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wrappers)
ad = wrappers.ad
require, digest = ad.require, ad.digest
CENTRAL = 0x2bda7c0
ENTRY = 0x2c19100
VOTE = 0x3c33f10
TABLE = 0x609f00
SLOTS = {
    0x64e5bc0: VOTE, 0x64e5bc8: 0x3c47b60, 0x64e5bd0: 0x3c348b0,
    0x64e7098: 0x3c3ae00, 0x64e7980: 0x4221a90,
}
CONSTANTS = {
    0x455bc0: struct.pack('<dd', 300, 120),
    0x459418: struct.pack('<d', 518400),
    0x459ac0: struct.pack('<d', 86400),
    0x457660: struct.pack('<dd', .05, .1),
    0x451210: struct.pack('<II', 0x43300000, 0x45300000),
    0x450170: struct.pack('<dd', 2**52, 2**84),
    0x459010: struct.pack('<d', float('inf')),
    0x459090: struct.pack('<d', 2**64),
    0x459360: struct.pack('<d', 2**63),
    0x458d58: struct.pack('<d', 2**64-2048),
    0x4679d0: struct.pack('<iII', 0x7fffd6de, 86399, 999999999),
}
SITES = {
    0x2bda7d1: 'mov r15, rcx',
    0x2bda7d4: 'mov r12, rdx',
    0x2bda7d7: 'mov r13, rsi',
    0x2bda8fb: 'add r15, 8',
    0x2bda905: 'mov rdx, r12',
    0x2bda908: 'mov rcx, r15',
    0x2bda90b: 'call 0x2c19100',
    0x2bdaba0: 'add r15, 8',
    0x2bdabaa: 'mov rdx, r12',
    0x2bdabad: 'mov rcx, r15',
    0x2bdabb0: 'call 0x2c1f910',
    0x2c1f921: 'mov qword ptr [rsp + 0x60], rcx',
    0x2c1f926: 'mov r15, rdx',
    0x2c1f929: 'mov r14, rsi',
    0x2c1f934: 'call 0x2a8ab70',
    0x2c1fb93: 'call 0x2c202b0',
    0x2c1fbc9: 'xor r8d, r8d',
    0x2c1fbcc: 'call 0x2c206b0',
    0x2c1fbd1: 'cmp word ptr [rsp + 0x70], 0x1a2',
    0x2c1fbd8: 'jne 0x2c1fc95',
    0x2c1fbe1: 'mov rsi, qword ptr [rsp + 0x60]',
    0x2c1fbe6: 'mov rdx, r15',
    0x2c1fbe9: 'mov rcx, r14',
    0x2c1fbec: 'call 0x2484830',
    0x2c19111: 'mov qword ptr [rsp + 0xd8], rcx',
    0x2c19119: 'mov r12, rdx',
    0x2c1911c: 'mov r14, rsi',
    0x2c19127: 'call 0x2a8ab70',
    0x2c191d0: 'call 0x4717440',
    0x2c191e0: 'call 0x3ed25b0',
    0x2c1935d: 'mov word ptr [rax + 0x10], 0x120',
    0x2c19396: 'call 0x2c202b0',
    0x2c1939b: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c193a2: 'jne 0x2c19413',
    0x2c193ca: 'xor r8d, r8d',
    0x2c193cd: 'call 0x2c206b0',
    0x2c193d2: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c193d9: 'jne 0x2c194a8',
    0x2c193df: 'mov eax, dword ptr [r12 + 0x10]',
    0x2c193e4: 'mov dword ptr [rsp + 0x120], eax',
    0x2c193eb: 'movdqu xmm0, xmmword ptr [r12]',
    0x2c193f1: 'movdqa xmmword ptr [rsp + 0x110], xmm0',
    0x2c193fa: 'cmp byte ptr [r14 + 0xb9a], 3',
    0x2c19402: 'jne 0x2c19501',
    0x2c19408: 'mov word ptr [rbx + 0x10], 0x91',
    0x2c19501: 'lea rsi, [r14 + 0xd88]',
    0x2c19508: 'mov rax, qword ptr [rsp + 0xd8]',
    0x2c19510: 'movdqu xmm0, xmmword ptr [rax + 0x20]',
    0x2c19515: 'movdqu xmm1, xmmword ptr [rax + 0x30]',
    0x2c1951a: 'movdqa xmmword ptr [rsp + 0x30], xmm1',
    0x2c19520: 'movdqa xmmword ptr [rsp + 0x20], xmm0',
    0x2c19526: 'movzx r8d, byte ptr [rax + 0x49]',
    0x2c1952b: 'mov eax, dword ptr [r14 + 0x68]',
    0x2c1952f: 'mov dword ptr [rsp + 0xf0], eax',
    0x2c19536: 'mov rax, qword ptr [r14 + 0x60]',
    0x2c1953a: 'mov qword ptr [rsp + 0xe8], rax',
    0x2c19547: 'lea rdx, [rsp + 0x110]',
    0x2c1954f: 'lea rcx, [rsp + 0x20]',
    0x2c19554: 'lea r9, [rsp + 0xe8]',
    0x2c1955c: 'call qword ptr [rip + 0x38cc65e]',
    0x2c19562: 'cmp word ptr [rsp + 0x50], 0x1a2',
    0x2c19569: 'jne 0x2c1956f',
    0x2c1956b: 'mov al, 0xe',
    0x2c195c0: 'mov al, 0xf',
    0x2c195c2: 'mov byte ptr [rbx], al',
    0x2484844: 'movzx ebp, byte ptr [rcx + 0xb9a]',
    0x248484b: 'cmp bpl, 3',
    0x2484851: 'mov word ptr [rbx + 0x10], 0x91',
    0x2484862: 'cmp dword ptr [rcx], 1',
    0x2484865: 'mov qword ptr [rsp + 0x18], rsi',
    0x248486a: 'mov qword ptr [rsp + 0x38], rdx',
    0x248486f: 'jne 0x24848c3',
    0x2484871: 'mov rcx, qword ptr [r12 + 8]',
    0x2484876: 'mov rdx, qword ptr [r12 + 0x28]',
    0x248487b: 'movzx esi, bpl',
    0x2484884: 'xor r8d, r8d',
    0x2484887: 'call 0x421dc00',
    0x248488c: 'mov r14, qword ptr [r12 + 0x88]',
    0x2484894: 'cmp byte ptr [r12 + 0x80], 0',
    0x24848b1: 'mov word ptr [rbx + 0x10], 0x10a',
    0x24848c3: 'xorps xmm0, xmm0',
    0x24848c6: 'movaps xmmword ptr [rsp + 0x50], xmm0',
    0x24848cb: 'movaps xmmword ptr [rsp + 0x40], xmm0',
    0x24848d8: 'cmp byte ptr [r12 + 0x80], 0',
    0x24848ed: 'lea r15, [r12 + 0x80]',
    0x24848f5: 'lea r13, [r12 + 0x90]',
    0x248490a: 'lea r8, [r12 + 0xd88]',
    0x2484917: 'mov rsi, r13',
    0x248491a: 'mov rdx, r14',
    0x248491d: 'mov rcx, r15',
    0x2484923: 'call qword ptr [rip + 0x406129f]',
    0x248492e: 'cmp eax, 0x1a2',
    0x2484933: 'jne 0x248496d',
    0x248493f: 'mov rax, qword ptr [rsp + 0x18]',
    0x2484944: 'mov r13, qword ptr [rax + 0x10]',
    0x2484948: 'cmp r13, 0x64',
    0x248494c: 'jbe 0x24849f7',
    0x2484952: 'mov word ptr [rbx + 0x10], 0x158',
    0x2484a00: 'mov rcx, qword ptr [rsp + 0x90]',
    0x2484a08: 'mov qword ptr [rsp + 0x30], rcx',
    0x2484a41: 'mov r15, qword ptr [rax + 0x28]',
    0x2484a45: 'cmp r15, 0x3e8',
    0x2484a4c: 'jbe 0x2484ac8',
    0x2484a52: 'mov word ptr [rbx + 0x10], 0x158',
    0x2484a7f: 'cmp r15, 0x3e8',
    0x2484b11: 'movzx eax, byte ptr [rax + 0x59]',
    0x2484b15: 'mov ecx, dword ptr [r12 + 0x68]',
    0x2484b21: 'mov rcx, qword ptr [r12 + 0x60]',
    0x2484b2e: 'mov byte ptr [rsp + 0x168], bpl',
    0x2484b36: 'mov rcx, qword ptr [rsp + 0x38]',
    0x2484b3b: 'movups xmm0, xmmword ptr [rcx]',
    0x2484b3e: 'movups xmmword ptr [rsp + 0x154], xmm0',
    0x2484b46: 'mov ecx, dword ptr [rcx + 0x10]',
    0x2484b49: 'mov dword ptr [rsp + 0x164], ecx',
    0x2484b50: 'movaps xmm0, xmmword ptr [rsp + 0x40]',
    0x2484b55: 'movaps xmm1, xmmword ptr [rsp + 0x50]',
    0x2484b5a: 'movups xmmword ptr [rsp + 0x120], xmm0',
    0x2484b62: 'movups xmmword ptr [rsp + 0x130], xmm1',
    0x2484b7f: 'mov qword ptr [rsp + 0x100], r13',
    0x2484b97: 'mov qword ptr [rsp + 0x118], r15',
    0x2484b9f: 'mov byte ptr [rsp + 0x169], al',
    0x2484ba6: 'mov rax, qword ptr [rsp + 0x30]',
    0x2484bab: 'mov qword ptr [rsp + 0x140], rax',
    0x2484bb8: 'lea rdx, [rsp + 0xf0]',
    0x2484bc0: 'mov rsi, r14',
    0x2484bc3: 'call qword ptr [rip + 0x4061007]',
    0x2484bc9: 'cmp word ptr [rsp + 0x60], 0x1a2',
    0x2484bd9: 'jne 0x2484bfe',
    0x2484be5: 'movups xmmword ptr [rbx + 0x11], xmm1',
    0x2484be9: 'movups xmmword ptr [rbx + 1], xmm0',
    0x2484bed: 'mov byte ptr [rbx], 0xb',
    0x3c33f21: 'mov qword ptr [rsp + 0x30], r9',
    0x3c33f26: 'mov ebp, r8d',
    0x3c33f29: 'mov r12, rcx',
    0x3c33f2c: 'mov r15, rdx',
    0x3c33f37: 'cmp rax, qword ptr [rsi + 0x130]',
    0x3c33f59: 'mov dword ptr [rsp + 0x24], ebp',
    0x3c33fb9: 'mov edx, 0x20',
    0x3c3409f: 'cmp ecx, dword ptr [rbp + 0x58]',
    0x3c340a2: 'setg al',
    0x3c340aa: 'cmp eax, dword ptr [rbp + 0x5c]',
    0x3c340ad: 'seta al',
    0x3c340b5: 'mov si, 0x117',
    0x3c340b9: 'cmp eax, dword ptr [rbp + 0x60]',
    0x3c340bc: 'jbe 0x3c340cf',
    0x3c34174: 'je 0x3c3431e',
    0x3c341a8: 'mov si, 0x114',
    0x3c341ef: 'call qword ptr [rip + 0x28b378b]',
    0x3c341f8: 'je 0x3c34327',
    0x3c34203: 'lea rax, [rbp + 0x58]',
    0x3c3423d: 'call 0x4221ca0',
    0x3c3424c: 'cmp qword ptr [r15 + 0x228], rax',
    0x3c3431e: 'mov si, 0x115',
    0x3c34327: 'mov si, 0x116',
    0x3c34391: 'mov eax, dword ptr [rbx + 8]',
    0x3c3439e: 'je 0x3c343be',
    0x3c343a0: 'cmp dword ptr [rsp + 0x4c], eax',
    0x3c343a4: 'setl cl',
    0x3c343ad: 'cmp dword ptr [rdx + 4], eax',
    0x3c343b0: 'setb cl',
    0x3c343b9: 'cmp dword ptr [rdx + 8], eax',
    0x3c343bc: 'jb 0x3c343cb',
    0x3c343be: 'mov dword ptr [rbx + 8], 0',
    0x3c343d3: 'shr rax, 0x3e',
    0x3c343d7: 'jne 0x3c343e2',
    0x3c343d9: 'shl rcx, 2',
    0x3c34625: 'mov rax, qword ptr [rsp + 0x10]',
    0x3c34632: 'mov eax, dword ptr [rsp + 0x24]',
    0x3c34636: 'mov byte ptr [rsp + 0xc0], al',
    0x3c34764: 'mov qword ptr [rbx], rax',
    0x3c3476b: 'mov byte ptr [rbx + 8], al',
    0x3c3476e: 'mov si, 0x1a2',
    0x3c348c4: 'movzx eax, byte ptr [rdx + 0x78]',
    0x3c348cf: 'mov eax, dword ptr [rdx + 0x74]',
    0x3c348d6: 'movups xmm0, xmmword ptr [rdx + 0x64]',
    0x3c348df: 'movups xmm0, xmmword ptr [rdx + 0x30]',
    0x3c348e3: 'movupd xmm1, xmmword ptr [rdx + 0x40]',
    0x3c3491e: 'lea rax, [rcx - 0x33]',
    0x3c34922: 'mov cx, 0x10f',
    0x3c34926: 'cmp rax, -0x32',
    0x3c3492a: 'jb 0x3c34c2c',
    0x3c3493f: 'add rax, -0x3e9',
    0x3c34945: 'mov cx, 0x110',
    0x3c34949: 'cmp rax, -0x3e8',
    0x3c3494f: 'jb 0x3c34c2c',
    0x3c3495c: 'movzx ecx, byte ptr [rbp + 0x79]',
    0x3c34964: 'mov rcx, qword ptr [rbp + 0x50]',
    0x3c34968: 'mov qword ptr [rsp + 0x108], rcx',
    0x3c34970: 'lea rdi, [rsi + 0xf0]',
    0x3c3498b: 'call qword ptr [rip + 0x28b2fef]',
    0x3c34991: 'mov cx, 0x111',
    0x3c34995: 'cmp rax, 0x3b9aca00',
    0x3c3499b: 'jb 0x3c34c2c',
    0x3c349a5: 'lea rdi, [r15 + 0x130]',
    0x3c34b09: 'mov cx, 0x112',
    0x3c34b53: 'mov cx, 0x112',
    0x3c34c14: 'call 0x37bfea0',
    0x3c34c22: 'mov cx, 0x113',
    0x3c34c26: 'cmp rax, 2',
    0x3c34c2a: 'jbe 0x3c34c6f',
    0x3c34c73: 'movzx eax, byte ptr [rsp + 0xe0]',
    0x3c34c7b: 'dec al',
    0x3c34c7d: 'cmp al, 2',
    0x3c34c7f: 'jae 0x3c34c99',
    0x3c34c83: 'cmp byte ptr [rsp + 7], 0',
    0x3c34c88: 'sete al',
    0x3c34c8b: 'lea rcx, [rip - 0x37df0d2]',
    0x3c34c92: 'movsd xmm0, qword ptr [rcx + rax*8]',
    0x3c34c99: 'cmp byte ptr [rsp + 7], 0',
    0x3c34c9e: 'je 0x3c34caa',
    0x3c34ca0: 'movsd xmm0, qword ptr [rip - 0x37db890]',
    0x3c34caa: 'movsd xmm0, qword ptr [rip - 0x37db1f2]',
    0x3c34cc8: 'call qword ptr [rip + 0x28ac2a2]',
    0x3c34d30: 'call qword ptr [rip + 0x28ac242]',
    0x3c34da2: 'call qword ptr [rip + 0x28abcf8]',
    0x3c34daa: 'je 0x3c34dbf',
    0x3c34dc7: 'lea r15, [rip - 0x37cd3fe]',
    0x3c34dd3: 'movzx eax, byte ptr [rsp + 7]',
    0x3c34dee: 'lea rcx, [rip - 0x37dd795]',
    0x3c34df5: 'movsd xmm0, qword ptr [rsp + 0x108]',
    0x3c34dfe: 'unpcklps xmm0, xmmword ptr [rip - 0x37e3bf5]',
    0x3c34e05: 'subpd xmm0, xmmword ptr [rip - 0x37e4c9d]',
    0x3c34e15: 'addsd xmm2, xmm0',
    0x3c34e19: 'mulsd xmm2, qword ptr [rcx + rax*8]',
    0x3c34e22: 'ucomisd xmm2, qword ptr [rip - 0x37dbe1a]',
    0x3c34e30: 'ucomisd xmm2, qword ptr [rip - 0x37dbda8]',
    0x3c34e46: 'cvttsd2si rax, xmm1',
    0x3c34e52: 'subsd xmm2, qword ptr [rip - 0x37dbafa]',
    0x3c34e5a: 'cvttsd2si rdx, xmm2',
    0x3c34e73: 'ucomisd xmm1, qword ptr [rip - 0x37dc123]',
    0x3c34e82: 'cmovbe rcx, rax',
    0x3c34ecc: 'mov qword ptr [rsp + 0xb8], rax',
    0x3c34ee2: 'mov qword ptr [rsp + 0x90], 0',
    0x3c34f0c: 'movups xmmword ptr [rsp + 0xc4], xmm0',
    0x3c34f1f: 'mov qword ptr [rsp + 0xb0], rcx',
    0x3c34f2c: 'mov byte ptr [rsp + 0xd8], al',
    0x3c34f43: 'call 0x3cd9ee0',
    0x3c34f69: 'mov word ptr [r14], 0x1a2',
    0x3c47b71: 'mov qword ptr [rsp + 0x80], r8',
    0x3c47b8e: 'mov r15, rdx',
    0x3c47b9f: 'mov r14, qword ptr [rcx + 0x510]',
    0x3c47c93: 'mov r13, qword ptr [rax]',
    0x3c47c96: 'mov r14, qword ptr [rbp + 0x530]',
    0x3c47daf: 'sub rcx, qword ptr [rax]',
    0x3c47db2: 'cmovae rdx, rcx',
    0x3c47db6: 'mov qword ptr [rsp + 8], rdx',
    0x3c47dbe: 'mov qword ptr [rsp + 0x78], r13',
    0x3c47f3f: 'cmp qword ptr [r12 + 8], r15',
    0x3c47f44: 'sete cl',
    0x3c47f47: 'and cl, byte ptr [r12]',
    0x3c47f4b: 'mov byte ptr [rsp + 0x90], cl',
    0x3c48243: 'mov r12, qword ptr [rax]',
    0x3c48267: 'mov r12, qword ptr [rax]',
    0x3c482aa: 'mov eax, dword ptr [rsp + 0xd0]',
    0x3c482d4: 'call qword ptr [rip + 0x289edbe]',
    0x3c482da: 'add r12, qword ptr [rsp + 0x50]',
    0x3c482df: 'jb 0x3c4846d',
    0x3c482e5: 'add r12, qword ptr [rsp + 0x58]',
    0x3c482ea: 'jb 0x3c4846d',
    0x3c482f0: 'add r12, qword ptr [rsp + 0x60]',
    0x3c482f5: 'jb 0x3c4846d',
    0x3c48304: 'add rbx, r12',
    0x3c48307: 'jb 0x3c4846d',
    0x3c48376: 'mov r13, qword ptr [rsp + 8]',
    0x3c4837e: 'sub rax, rbx',
    0x3c48381: 'cmovae r12, rax',
    0x3c48385: 'cmp r15, 1',
    0x3c4838b: 'movabs rax, 0xffffdb9ec6357fff',
    0x3c4839a: 'cmp r15, rax',
    0x3c483a2: 'ja 0x3c48472',
    0x3c483a8: 'movabs rax, 0x246139ca8000',
    0x3c483b2: 'add r15, rax',
    0x3c483e1: 'cmp byte ptr [rcx + 0x88], 0',
    0x3c483e8: 'mov rbx, qword ptr [rcx + 0x90]',
    0x3c483ef: 'cmovne rax, rbx',
    0x3c483f3: 'sub r12, rax',
    0x3c483f8: 'xor r12d, r12d',
    0x3c48420: 'mov qword ptr [r14 + 0x20], r15',
    0x3c48428: 'mov qword ptr [r14 + 0x30], r12',
    0x3c48430: 'mov word ptr [r14], 0x1a2',
    0x3c48472: 'mov word ptr [r14], 0xc3',
    0x37bfed9: 'movdqu xmm0, xmmword ptr [rdi + 0x64]',
    0x37bfede: 'movdqu xmm1, xmmword ptr [rdx]',
    0x37bfee2: 'pcmpeqb xmm1, xmm0',
    0x37bfee6: 'movd xmm0, dword ptr [rdi + 0x74]',
    0x37bfeeb: 'movd xmm2, dword ptr [rdx + 0x10]',
    0x37bfef0: 'pcmpeqb xmm2, xmm0',
    0x37bfef4: 'pand xmm2, xmm1',
    0x37bfef8: 'pmovmskb edi, xmm2',
    0x37bfeff: 'cmp edi, 0xffff',
    0x37bff05: 'sete r14b',
    0x37bff0c: 'add rsi, r14',
    0x3c3ae21: 'lea rdi, [rsi + 0x268]',
    0x3c3af78: 'movups xmm0, xmmword ptr [r13]',
    0x3c3af7d: 'movaps xmmword ptr [rsp + 0x30], xmm0',
    0x3c3af8c: 'mov rbx, qword ptr [rbp + 0x228]',
    0x3c3b156: 'mov rax, qword ptr [r12]',
    0x3c3b15a: 'mov qword ptr [rsp], rax',
    0x3c3b241: 'sub rbx, qword ptr [r12]',
    0x3c3b245: 'cmovb rbx, rax',
    0x3c3b249: 'add rbp, 0xf0',
    0x3c3b256: 'call qword ptr [rip + 0x28ac724]',
    0x3c3b25c: 'mov qword ptr [r15], rax',
    0x3c3b25f: 'mov qword ptr [r15 + 8], rbx',
    0x3c3b268: 'movups xmmword ptr [r15 + 0x10], xmm0',
    0x4221c7c: 'call 0x434f410',
    0x4221c81: 'xor ecx, ecx',
    0x4221c83: 'test al, 1',
    0x4221c85: 'cmovne rcx, rdx',
    0x4221c89: 'mov rax, rcx',
    0x434f54d: 'add rcx, rbx',
    0x434f550: 'jb 0x434f577',
    0x434f565: 'mov eax, 1',
    0x434f577: 'xor eax, eax',
    0x4221e94: 'mov rax, qword ptr [rsp]',
    0x4221e98: 'mov ebp, dword ptr [rax]',
    0x4221e9a: 'mov r15d, dword ptr [rax + 4]',
    0x4221e9e: 'mov r12d, dword ptr [rax + 8]',
    0x4221ec0: 'mov rax, r13',
    0x4221ec3: 'add rdx, 8',
    0x4221ece: 'mov rax, qword ptr [rax]',
    0x4221ed6: 'mov dword ptr [rdx + 8], ecx',
    0x4221ed9: 'mov qword ptr [rdx], rax',
    0x4221edf: 'call 0x4505a10',
    0x4221ee9: 'mov eax, dword ptr [rdx + 0x10]',
    0x4221ef0: 'mov rax, qword ptr [rdx + 8]',
    0x4221ef9: 'cmp ebp, eax',
    0x4221efb: 'setl cl',
    0x4221f00: 'cmp r15d, dword ptr [rsp + 0xc]',
    0x4221f05: 'setb cl',
    0x4221f0e: 'cmp r12d, dword ptr [rsp + 0x10]',
    0x4221f13: 'jb 0x4221ec0',
    0x4221f26: 'jne 0x4221ec0',
    0x421dc11: 'mov r14, r8',
    0x421dc17: 'cmp sil, 2',
    0x421dc1b: 'mov qword ptr [rsp + 0x28], rcx',
    0x421dc20: 'jae 0x421dcd2',
    0x421dc26: 'movabs rax, 0xf1357aea2e62a9c5',
    0x421dcd6: 'cmp eax, 2',
    0x421dcdf: 'cmp rdx, 0x19067a34',
    0x421dce6: 'ja 0x421dc26',
    0x421dcec: 'cmp rdx, 0xdf59bc0',
}


def build(probe):
    inputs = {
        BASE / 'main.rs': '6ff318fea58a21424e1678f14d35a9e9ddb8e176e2f1dc87b7f1229427d23612',
        wrappers.HARNESS / 'ad_res_unit/src/other.rs':
            '9e4282c1b944d92c379f6529b412b8a280a90f935ca44fd28ee86eb60d027157',
        wrappers.HARNESS / 'Cargo.lock':
            '37e4d106956bca302ab7ebe8458b444565a715528607b4061182396de05e6630',
    }
    out = {}
    with TemporaryDirectory() as tmp:
        directory = Path(tmp)
        for path, expected in inputs.items():
            require(digest(path.read_bytes()) == expected, path.name)
            if path.suffix == '.rs':
                shutil.copyfile(path, directory / path.name)
        patch = 'handlers.patch'
        subprocess.run(['patch', '-s', '--fuzz=0', 'main.rs'], cwd=tmp, check=True,
                       input=(HERE / patch).read_bytes())
        shutil.copyfile(HERE / 'boundary.rs', directory / 'boundary.rs')
        deps = probe.resolve() / 'release/deps'
        rust = ['rustc', '+1.95.0', '-O', '--edition=2021', '-Coverflow-checks=yes']
        subprocess.run(rust + ['--crate-type=lib', 'boundary.rs'], cwd=tmp, check=True)
        cmd = rust + ['-Ccodegen-units=16', '-Clto=thin', '--emit=obj',
                      '-L', 'dependency=' + str(deps), '--extern', 'boundary=libboundary.rlib']
        for name in ('eq_lib', 'indexmap', 'tikv_jemallocator'):
            lib, = deps.glob('lib' + name + '-*.rlib')
            cmd += ['--extern', f'{name}={lib}']
        subprocess.run(cmd + ['main.rs'], cwd=tmp, check=True)
        for file in directory.glob('main.main.*.rcgu.o'):
            obj = file.read_bytes()
            for names, body, fields in ad.object_functions(obj):
                for key in ('gov',):
                    symbol = next((n for n in names if f'e2b_{key}17h' in n), None)
                    if symbol:
                        rel = ad.symbols(obj, symbol)
                        require(fields == [r[:3] for r in rel] and key not in out, symbol)
                        out[key] = symbol, body, rel
    require(out.keys() == {'gov'}, 'missing root')
    return out['gov']


def render(probes):
    image = ad.load_image()
    core = (CORE / 'records.json').read_bytes()
    require(digest(core) == '12115b727f8c207992ae19bdc68cabbb07ed8a493bdb32121e563261d9d8eee1',
            'vote core packet')
    paths = {
        'node115-staking/src/governance.rs':
            'c9469b385c13ecc7a47fa06459e7832803827862d16a1ee908f98e5d025ccb2d',
        'node115-event-context-id/lib.rs':
            '2760cd52cc2cdbcd2b79614dc2fec21a3cbe4fd005b646be44acf1bba74e4860',
        'node115-sponge-permutation/lib.rs':
            '54d751f5d2366fdba907838d5980826b6fd48c3764adf338c55c13a950a6e0f8',
    }
    for name, hashed in paths.items():
        require(digest((ad.ROOT / 'src' / name).read_bytes()) == hashed, name)
    scope = json.loads((ad.CLOSURE / 'records.json').read_bytes())['router_handler_fdes']
    dyn = {va: (info, add) for va, info, add in struct.iter_unpack(
        '<QQq', ad.part(image.blob, image.named['.rela.dyn'])) if va in SLOTS}
    require(set(dyn) == set(SLOTS), 'slots')
    bindings, constants, cells = [], [], []

    def checked(raw, expected, key):
        def accept(buf):
            require(buf == expected, key)
        accept(raw)
        try:
            accept(ad.mutate(raw, len(raw)-1))
        except ValueError:
            return
        raise ValueError(f'undetected mutation {key}')

    for slot, target in SLOTS.items():
        raw = struct.pack('<Qq', *dyn[slot])
        checked(raw, struct.pack('<Qq', 8, target), hex(slot))
        bindings.append(dict(slot=hex(slot), target=hex(target), info_addend=raw.hex()))
    for va, expected in CONSTANTS.items():
        raw = ad.read(image, va, len(expected))
        checked(raw, expected, hex(va))
        constants.append(dict(va=hex(va), raw=raw.hex()))
    for arm, entry, branch in [(49, 0x2c1f910, 0x2bdaba0), (50, ENTRY, 0x2bda8fb)]:
        row = scope[arm]
        start, end = image.exact_fde(entry)
        require(row['index'] == arm and row['tag'] == hex(arm+0x86) and
                (start, end) == (int(row['start'], 16), int(row['end'], 16)), 'closure')
        cell = ad.read(image, TABLE + arm*4, 4)
        checked(cell, struct.pack('<i', branch - TABLE), f'arm {arm}')
        cells.append(dict(arm=arm, branch=hex(branch), target=hex(entry), cell=cell.hex()))

    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    roots, ops, buffers = [], {}, {}
    for va in (CENTRAL, 0x2c1f910, ENTRY, 0x2484830, VOTE, 0x3c348b0, 0x3c47b60,
               0x37bfea0, 0x3c3ae00, 0x4221a90, 0x434f410, 0x4221ca0, 0x421dc00):
        start, end = image.exact_fde(va)
        raw = ad.read(image, va, end-start)
        buffers[va] = raw
        decoded = list(md.disasm(raw, start))
        require(va == start and sum(i.size for i in decoded) == len(raw), 'full decode')
        ops.update({i.address: i for i in decoded})
        roots.append(dict(start=hex(va), end=hex(end), sha256=digest(raw), count=len(decoded)))
    require(digest(buffers[VOTE]) == json.loads(core)['windows'][0]['sha256'], 'vote FDE')
    require(len(buffers[ENTRY]) == 1290 and len(buffers[0x2c1f910]) == 1061, 'wrappers')
    selected = []

    def check(va, data):
        ins = next(md.disasm(data, va), None)
        require(ins and ins.size == len(data) and f'{ins.mnemonic} {ins.op_str}' == SITES[va],
                hex(va))

    for va in SITES:
        raw = bytes(ops[va].bytes)
        check(va, raw)
        selected.append(dict(va=hex(va), offset=image.offset(va), raw=raw.hex(), op=SITES[va]))
        try:
            check(va, ad.mutate(raw, len(raw)-1))
        except ValueError:
            continue
        raise ValueError(f'undetected operand mutation {va:#x}')
    print(f'{len(roots)} FDEs, {len(selected)} independently rejected instruction mutations')
    print(f'{len(cells)} switch, {len(bindings)} slot and {len(constants)} data controls')
    left, right = probes
    require(left.resolve() != right.resolve(), 'distinct probe builds')
    symbol, body, fields = build(left)
    require((symbol, body, fields) == build(right), 'rebuild drift')
    target = buffers[ENTRY]
    print(f'GovVote, target {len(target)}, rebuilt {len(body)}')
    require(len(body) == 1304 and len(target) == 1290, 'negative result')
    rebuilt = dict(symbol=symbol, size=len(body), sha256=digest(body),
                   relocations=[dict(offset=o, kind=t, width=4, addend=a, symbol=s)
                                for o, t, a, s in fields],
                   status='unequal extent, no mask or credit')
    record = dict(sha256=ad.SHA256, cells=cells, slots=bindings, constants=constants,
                  fdes=roots, sites=selected, rebuilt=rebuilt)
    return {'records.json': json.dumps(record, indent=2) + '\n', 'rebuilt.hex': body.hex() + '\n'}


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--probe', type=Path, nargs=2, required=True)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    for name, value in render(args.probe).items():
        path = HERE / name
        if args.write:
            path.write_text(value)
        require(path.read_bytes() == value.encode(), 'drift ' + name)
