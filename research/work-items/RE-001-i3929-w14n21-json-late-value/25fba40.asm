0x25fba40: 53  push rbx
0x25fba41: b814000000  mov eax, 0x14
0x25fba46: 4881ff10270000  cmp rdi, 0x2710
0x25fba4d: 0f82aa000000  jb 0x25fbafd
0x25fba53: b914000000  mov ecx, 0x14
0x25fba58: 49b84b598638d6c56d34  movabs r8, 0x346dc5d63886594b
0x25fba62: 4c8d0d1a59fffd  lea r9, [rip - 0x200a6e6]
0x25fba69: 0f1f8000000000  nop dword ptr [rax]
0x25fba70: 4889f8  mov rax, rdi
0x25fba73: 49f7e0  mul r8
0x25fba76: 4889c8  mov rax, rcx
0x25fba79: 4883c0fc  add rax, -4
0x25fba7d: 0f80e5000000  jo 0x25fbb68
0x25fba83: 48c1ea0b  shr rdx, 0xb
0x25fba87: 4c69da10270000  imul r11, rdx, 0x2710
0x25fba8e: 4989fa  mov r10, rdi
0x25fba91: 4d29da  sub r10, r11
0x25fba94: 4589d3  mov r11d, r10d
0x25fba97: 41c1eb02  shr r11d, 2
0x25fba9b: 450fb7db  movzx r11d, r11w
0x25fba9f: 4169db7b140000  imul ebx, r11d, 0x147b
0x25fbaa6: c1eb11  shr ebx, 0x11
0x25fbaa9: 450fb71c59  movzx r11d, word ptr [r9 + rbx*2]
0x25fbaae: 6644891c06  mov word ptr [rsi + rax], r11w
0x25fbab3: 4989c3  mov r11, rax
0x25fbab6: 4983c302  add r11, 2
0x25fbaba: 0f80b5000000  jo 0x25fbb75
0x25fbac0: 6bdb64  imul ebx, ebx, 0x64
0x25fbac3: 4129da  sub r10d, ebx
0x25fbac6: 450fb7d2  movzx r10d, r10w
0x25fbaca: 470fb71451  movzx r10d, word ptr [r9 + r10*2]
0x25fbacf: 664689141e  mov word ptr [rsi + r11], r10w
0x25fbad4: 4883c1fc  add rcx, -4
0x25fbad8: 4881ffffe0f505  cmp rdi, 0x5f5e0ff
0x25fbadf: 4889d7  mov rdi, rdx
0x25fbae2: 778c  ja 0x25fba70
0x25fbae4: 4883fa63  cmp rdx, 0x63
0x25fbae8: 771c  ja 0x25fbb06
0x25fbaea: 4883fa0a  cmp rdx, 0xa
0x25fbaee: 734d  jae 0x25fbb3d
0x25fbaf0: 48ffc8  dec rax
0x25fbaf3: 7073  jo 0x25fbb68
0x25fbaf5: 80ca30  or dl, 0x30
0x25fbaf8: 881406  mov byte ptr [rsi + rax], dl
0x25fbafb: eb55  jmp 0x25fbb52
0x25fbafd: 4889fa  mov rdx, rdi
0x25fbb00: 4883fa63  cmp rdx, 0x63
0x25fbb04: 76e4  jbe 0x25fbaea
0x25fbb06: 4883c0fe  add rax, -2
0x25fbb0a: 705c  jo 0x25fbb68
0x25fbb0c: 89d1  mov ecx, edx
0x25fbb0e: c1e902  shr ecx, 2
0x25fbb11: 0fb7c9  movzx ecx, cx
0x25fbb14: 69c97b140000  imul ecx, ecx, 0x147b
0x25fbb1a: c1e911  shr ecx, 0x11
0x25fbb1d: 6bf964  imul edi, ecx, 0x64
0x25fbb20: 29fa  sub edx, edi
0x25fbb22: 0fb7d2  movzx edx, dx
0x25fbb25: 488d3d5758fffd  lea rdi, [rip - 0x200a7a9]
0x25fbb2c: 0fb71457  movzx edx, word ptr [rdi + rdx*2]
0x25fbb30: 66891406  mov word ptr [rsi + rax], dx
0x25fbb34: 4889ca  mov rdx, rcx
0x25fbb37: 4883fa0a  cmp rdx, 0xa
0x25fbb3b: 72b3  jb 0x25fbaf0
0x25fbb3d: 4883c0fe  add rax, -2
0x25fbb41: 7025  jo 0x25fbb68
0x25fbb43: 488d0d3958fffd  lea rcx, [rip - 0x200a7c7]
0x25fbb4a: 0fb70c51  movzx ecx, word ptr [rcx + rdx*2]
0x25fbb4e: 66890c06  mov word ptr [rsi + rax], cx
0x25fbb52: 4883f814  cmp rax, 0x14
0x25fbb56: 7710  ja 0x25fbb68
0x25fbb58: ba14000000  mov edx, 0x14
0x25fbb5d: 4829c2  sub rdx, rax
0x25fbb60: 4801c6  add rsi, rax
0x25fbb63: 4889f0  mov rax, rsi
0x25fbb66: 5b  pop rbx
0x25fbb67: c3  ret
0x25fbb68: 488d3d297ae303  lea rdi, [rip + 0x3e37a29]
0x25fbb6f: ff15d33cee03  call qword ptr [rip + 0x3ee3cd3]
0x25fbb75: 488d3d1c7ae303  lea rdi, [rip + 0x3e37a1c]
0x25fbb7c: ff159e39ee03  call qword ptr [rip + 0x3ee399e]
