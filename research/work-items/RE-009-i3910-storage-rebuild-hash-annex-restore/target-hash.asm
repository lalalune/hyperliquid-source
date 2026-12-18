61c34a0: f30f1efa endbr64
61c34a4: 69c693a7a4c6 imul eax, esi, 0xc6a4a793
61c34aa: 4c8d0437 lea r8, [rdi + rsi]
61c34ae: 4c8d4f04 lea r9, [rdi + 4]
61c34b2: 31d0 xor eax, edx
61c34b4: 4d39c8 cmp r8, r9
61c34b7: 722c jb 0x61c34e5
61c34b9: 4c89ca mov rdx, r9
61c34bc: 0f1f4000 nop dword ptr [rax]
61c34c0: 0342fc add eax, dword ptr [rdx - 4]
61c34c3: 4883c204 add rdx, 4
61c34c7: 69c893a7a4c6 imul ecx, eax, 0xc6a4a793
61c34cd: 89c8 mov eax, ecx
61c34cf: c1e810 shr eax, 0x10
61c34d2: 31c8 xor eax, ecx
61c34d4: 4939d0 cmp r8, rdx
61c34d7: 73e7 jae 0x61c34c0
61c34d9: 4883ee04 sub rsi, 4
61c34dd: 4883e6fc and rsi, 0xfffffffffffffffc
61c34e1: 498d3c31 lea rdi, [r9 + rsi]
61c34e5: 4929f8 sub r8, rdi
61c34e8: 4983f802 cmp r8, 2
61c34ec: 741b je 0x61c3509
61c34ee: 4983f803 cmp r8, 3
61c34f2: 740c je 0x61c3500
61c34f4: 4983f801 cmp r8, 1
61c34f8: 7418 je 0x61c3512
61c34fa: c3 ret
61c34fb: 0f1f440000 nop dword ptr [rax + rax]
61c3500: 0fbe5702 movsx edx, byte ptr [rdi + 2]
61c3504: c1e210 shl edx, 0x10
61c3507: 01d0 add eax, edx
61c3509: 0fbe5701 movsx edx, byte ptr [rdi + 1]
61c350d: c1e208 shl edx, 8
61c3510: 01d0 add eax, edx
61c3512: 0fbe17 movsx edx, byte ptr [rdi]
61c3515: 01c2 add edx, eax
61c3517: 69d293a7a4c6 imul edx, edx, 0xc6a4a793
61c351d: 89d0 mov eax, edx
61c351f: c1e818 shr eax, 0x18
61c3522: 31d0 xor eax, edx
61c3524: c3 ret
