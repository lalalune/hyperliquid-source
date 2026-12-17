0x28dc570: 53  push rbx
0x28dc571: 488b07  mov rax, qword ptr [rdi]
0x28dc574: 488d15c9fdd1fd  lea rdx, [rip - 0x22e0237]
0x28dc57b: 48630482  movsxd rax, dword ptr [rdx + rax*4]
0x28dc57f: 4801d0  add rax, rdx
0x28dc582: ffe0  jmp rax
0x28dc584: 488b1e  mov rbx, qword ptr [rsi]
0x28dc587: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc58b: 483933  cmp qword ptr [rbx], rsi
0x28dc58e: 0f84ed000000  je 0x28dc681
0x28dc594: 488b4308  mov rax, qword ptr [rbx + 8]
0x28dc598: c6043022  mov byte ptr [rax + rsi], 0x22
0x28dc59c: 48ffc6  inc rsi
0x28dc59f: 48897310  mov qword ptr [rbx + 0x10], rsi
0x28dc5a3: 488d35e523d2fd  lea rsi, [rip - 0x22ddc1b]
0x28dc5aa: eb6d  jmp 0x28dc619
0x28dc5ac: 488b1e  mov rbx, qword ptr [rsi]
0x28dc5af: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc5b3: 483933  cmp qword ptr [rbx], rsi
0x28dc5b6: 0f84a4000000  je 0x28dc660
0x28dc5bc: 488b4308  mov rax, qword ptr [rbx + 8]
0x28dc5c0: c6043022  mov byte ptr [rax + rsi], 0x22
0x28dc5c4: 48ffc6  inc rsi
0x28dc5c7: 48897310  mov qword ptr [rbx + 0x10], rsi
0x28dc5cb: 488d35bc23d2fd  lea rsi, [rip - 0x22ddc44]
0x28dc5d2: eb45  jmp 0x28dc619
0x28dc5d4: 4889f9  mov rcx, rdi
0x28dc5d7: 4883c108  add rcx, 8
0x28dc5db: 488d057b25d2fd  lea rax, [rip - 0x22dda85]
0x28dc5e2: ba01000000  mov edx, 1
0x28dc5e7: 4889f7  mov rdi, rsi
0x28dc5ea: 4889c6  mov rsi, rax
0x28dc5ed: 5b  pop rbx
0x28dc5ee: e92d84f5ff  jmp 0x2834a20
0x28dc5f3: 488b1e  mov rbx, qword ptr [rsi]
0x28dc5f6: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc5fa: 483933  cmp qword ptr [rbx], rsi
0x28dc5fd: 0f849f000000  je 0x28dc6a2
0x28dc603: 488b4308  mov rax, qword ptr [rbx + 8]
0x28dc607: c6043022  mov byte ptr [rax + rsi], 0x22
0x28dc60b: 48ffc6  inc rsi
0x28dc60e: 48897310  mov qword ptr [rbx + 0x10], rsi
0x28dc612: 488d350222d2fd  lea rsi, [rip - 0x22dddfe]
0x28dc619: ba01000000  mov edx, 1
0x28dc61e: 4889df  mov rdi, rbx
0x28dc621: e80a2dceff  call 0x25bf330
0x28dc626: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc62a: 483933  cmp qword ptr [rbx], rsi
0x28dc62d: 7413  je 0x28dc642
0x28dc62f: 488b4308  mov rax, qword ptr [rbx + 8]
0x28dc633: c6043022  mov byte ptr [rax + rsi], 0x22
0x28dc637: 48ffc6  inc rsi
0x28dc63a: 48897310  mov qword ptr [rbx + 0x10], rsi
0x28dc63e: 31c0  xor eax, eax
0x28dc640: 5b  pop rbx
0x28dc641: c3  ret
0x28dc642: ba01000000  mov edx, 1
0x28dc647: b901000000  mov ecx, 1
0x28dc64c: 41b801000000  mov r8d, 1
0x28dc652: 4889df  mov rdi, rbx
0x28dc655: e8f619a4ff  call 0x231e050
0x28dc65a: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc65e: ebcf  jmp 0x28dc62f
0x28dc660: ba01000000  mov edx, 1
0x28dc665: b901000000  mov ecx, 1
0x28dc66a: 41b801000000  mov r8d, 1
0x28dc670: 4889df  mov rdi, rbx
0x28dc673: e8d819a4ff  call 0x231e050
0x28dc678: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc67c: e93bffffff  jmp 0x28dc5bc
0x28dc681: ba01000000  mov edx, 1
0x28dc686: b901000000  mov ecx, 1
0x28dc68b: 41b801000000  mov r8d, 1
0x28dc691: 4889df  mov rdi, rbx
0x28dc694: e8b719a4ff  call 0x231e050
0x28dc699: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc69d: e9f2feffff  jmp 0x28dc594
0x28dc6a2: ba01000000  mov edx, 1
0x28dc6a7: b901000000  mov ecx, 1
0x28dc6ac: 41b801000000  mov r8d, 1
0x28dc6b2: 4889df  mov rdi, rbx
0x28dc6b5: e89619a4ff  call 0x231e050
0x28dc6ba: 488b7310  mov rsi, qword ptr [rbx + 0x10]
0x28dc6be: e940ffffff  jmp 0x28dc603
