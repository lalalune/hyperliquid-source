0x2666d7b  e8a08bb6ff  call 0x21cf920
0x2666d80  803c2401  cmp byte ptr [rsp], 1
0x2666d84  752a  jne 0x2666db0
0x2666df9  e81290b6ff  call 0x21cfe10
0x2666e03  833c2401  cmp dword ptr [rsp], 1
0x2666e07  7525  jne 0x2666e2e
0x21cf9dc  ff1566243104  call qword ptr [rip + 0x4312466]
0x21cfeaf  e8fce48200  call 0x29fe3b0
0x167a9cb  f6c201  test dl, 1
0x167a9e3  7508  jne 0x167a9ed
0x167a9f3  4939c0  cmp r8, rax
0x29fe3cd  742d  je 0x29fe3fc
0x29fe3db  742f  je 0x29fe40c
0x29fe3e9  7431  je 0x29fe41c
0x29fe3f7  e964f7ffff  jmp 0x29fdb60
0x29fe407  e904f2ffff  jmp 0x29fd610
0x29fe417  e9f4f1ffff  jmp 0x29fd610
0x29fe427  e9e4f1ffff  jmp 0x29fd610
0x29fd667  48ffca  dec rdx
0x29fd691  4180fb5f  cmp r11b, 0x5f
0x29fd6c7  4839d8  cmp rax, rbx
0x29fd6ca  0f86c9000000  jbe 0x29fd799
0x29fd6f8  4981fac0000000  cmp r10, 0xc0
0x29fd705  4d85f6  test r14, r14
0x29fd708  0f843dffffff  je 0x29fd64b
0x29fd770  4138c0  cmp r8b, al
0x29fd775  4584c0  test r8b, r8b
0x29fd778  7594  jne 0x29fd70e
0x29fdb90  48f7e1  mul rcx
0x29fdb93  71eb  jno 0x29fdb80
0x29fdbfe  83fe5f  cmp esi, 0x5f
0x29fdc27  4c39f1  cmp rcx, r14
0x29fdc58  4d39c5  cmp r13, r8
0x29fdc5e  0f855effffff  jne 0x29fdbc2
0x29fdc96  48f7e3  mul rbx
0x29fdcb6  4883d200  adc rdx, 0
0x29fdcc0  4885d2  test rdx, rdx
0x29fdcc3  0f84eafeffff  je 0x29fdbb3
0x29fdd67  4883d200  adc rdx, 0
0x29fdd6b  753b  jne 0x29fdda8
