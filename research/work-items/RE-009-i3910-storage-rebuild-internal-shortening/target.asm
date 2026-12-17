6144fd0: f30f1efa endbr64 
6144fd4: 4157 push r15
6144fd6: 4156 push r14
6144fd8: 4155 push r13
6144fda: 4154 push r12
6144fdc: 4989f4 mov r12, rsi
6144fdf: 55 push rbp
6144fe0: 4889fd mov rbp, rdi
6144fe3: 53 push rbx
6144fe4: 4883ec68 sub rsp, 0x68
6144fe8: 4c8b36 mov r14, qword ptr [rsi]
6144feb: 64488b042528000000 mov rax, qword ptr fs:[0x28]
6144ff4: 4889442458 mov qword ptr [rsp + 0x58], rax
6144ff9: 31c0 xor eax, eax
6144ffb: 488b4608 mov rax, qword ptr [rsi + 8]
6144fff: 4c8d6c2440 lea r13, [rsp + 0x40]
6145004: 4c893424 mov qword ptr [rsp], r14
6145008: 488d58f8 lea rbx, [rax - 8]
614500c: 488b4208 mov rax, qword ptr [rdx + 8]
6145010: 488b12 mov rdx, qword ptr [rdx]
6145013: 4c896c2430 mov qword ptr [rsp + 0x30], r13
6145018: 48895c2408 mov qword ptr [rsp + 8], rbx
614501d: 4883e808 sub rax, 8
6145021: 4889542410 mov qword ptr [rsp + 0x10], rdx
6145026: 4889442418 mov qword ptr [rsp + 0x18], rax
614502b: 4d85f6 test r14, r14
614502e: 7509 jne 0x6145039
6145030: 4885db test rbx, rbx
6145033: 0f8571010000 jne 0x61451aa
6145039: 48895c2420 mov qword ptr [rsp + 0x20], rbx
614503e: 4883fb0f cmp rbx, 0xf
6145042: 0f87d8000000 ja 0x6145120
6145048: 4883fb01 cmp rbx, 1
614504c: 0f85ae000000 jne 0x6145100
6145052: 410fb606 movzx eax, byte ptr [r14]
6145056: 4c8d7c2430 lea r15, [rsp + 0x30]
614505b: 88442440 mov byte ptr [rsp + 0x40], al
614505f: 4c89e8 mov rax, r13
6145062: 48895c2438 mov qword ptr [rsp + 0x38], rbx
6145067: 488d542410 lea rdx, [rsp + 0x10]
614506c: 4c89fe mov rsi, r15
614506f: 4889ef mov rdi, rbp
6145072: c6041800 mov byte ptr [rax + rbx], 0
6145076: 488b4500 mov rax, qword ptr [rbp]
614507a: ff90a0000000 call qword ptr [rax + 0xa0]
6145080: 488b442438 mov rax, qword ptr [rsp + 0x38]
6145085: 488b542430 mov rdx, qword ptr [rsp + 0x30]
614508a: 4839442408 cmp qword ptr [rsp + 8], rax
614508f: 722b jb 0x61450bc
6145091: 488b4d20 mov rcx, qword ptr [rbp + 0x20]
6145095: 488d5c2420 lea rbx, [rsp + 0x20]
614509a: 488d7d20 lea rdi, [rbp + 0x20]
614509e: 4889e6 mov rsi, rsp
61450a1: 488b4910 mov rcx, qword ptr [rcx + 0x10]
61450a5: 4889542420 mov qword ptr [rsp + 0x20], rdx
61450aa: 4889da mov rdx, rbx
61450ad: 4889442428 mov qword ptr [rsp + 0x28], rax
61450b2: ffd1 call rcx
61450b4: 85c0 test eax, eax
61450b6: 0f88a4000000 js 0x6145160
61450bc: 488b7c2430 mov rdi, qword ptr [rsp + 0x30]
61450c1: 4c39ef cmp rdi, r13
61450c4: 740e je 0x61450d4
61450c6: 488b442440 mov rax, qword ptr [rsp + 0x40]
61450cb: 488d7001 lea rsi, [rax + 1]
61450cf: e8acbc2a00 call 0x63f0d80
61450d4: 488b442458 mov rax, qword ptr [rsp + 0x58]
61450d9: 64482b042528000000 sub rax, qword ptr fs:[0x28]
61450e2: 0f85de000000 jne 0x61451c6
61450e8: 4883c468 add rsp, 0x68
61450ec: 5b pop rbx
61450ed: 5d pop rbp
61450ee: 415c pop r12
61450f0: 415d pop r13
61450f2: 415e pop r14
61450f4: 415f pop r15
61450f6: c3 ret 
61450f7: 660f1f840000000000 nop word ptr [rax + rax]
6145100: 4885db test rbx, rbx
6145103: 0f85de000000 jne 0x61451e7
6145109: 4c89e8 mov rax, r13
614510c: 4c8d7c2430 lea r15, [rsp + 0x30]
6145111: e94cffffff jmp 0x6145062
6145116: 662e0f1f840000000000 nop word ptr cs:[rax + rax]
6145120: 4c8d7c2430 lea r15, [rsp + 0x30]
6145125: 488d742420 lea rsi, [rsp + 0x20]
614512a: 31d2 xor edx, edx
614512c: 4c89ff mov rdi, r15
614512f: e8dcbc2a00 call 0x63f0e10
6145134: 4889442430 mov qword ptr [rsp + 0x30], rax
6145139: 4889c7 mov rdi, rax
614513c: 488b442420 mov rax, qword ptr [rsp + 0x20]
6145141: 4889442440 mov qword ptr [rsp + 0x40], rax
6145146: 4889da mov rdx, rbx
6145149: 4c89f6 mov rsi, r14
614514c: e80fb92a00 call 0x63f0a60
6145151: 488b5c2420 mov rbx, qword ptr [rsp + 0x20]
6145156: 488b442430 mov rax, qword ptr [rsp + 0x30]
614515b: e902ffffff jmp 0x6145062
6145160: 488d0544b182fa lea rax, [rip - 0x57d4ebc]
6145167: 0fb600 movzx eax, byte ptr [rax]
614516a: 480d00ffffff or rax, 0xffffffffffffff00
6145170: 4889442420 mov qword ptr [rsp + 0x20], rax
6145175: 48b8ffffffffffffff3f movabs rax, 0x3fffffffffffffff
614517f: 482b442438 sub rax, qword ptr [rsp + 0x38]
6145184: 4883f807 cmp rax, 7
6145188: 7641 jbe 0x61451cb
614518a: ba08000000 mov edx, 8
614518f: 4889de mov rsi, rbx
6145192: 4c89ff mov rdi, r15
6145195: e8a6bd2a00 call 0x63f0f40
614519a: 4c89fe mov rsi, r15
614519d: 4c89e7 mov rdi, r12
61451a0: e82bc02a00 call 0x63f11d0
61451a5: e912ffffff jmp 0x61450bc
61451aa: 488b442458 mov rax, qword ptr [rsp + 0x58]
61451af: 64482b042528000000 sub rax, qword ptr fs:[0x28]
61451b8: 750c jne 0x61451c6
61451ba: 488d3dd7e081fa lea rdi, [rip - 0x57e1f29]
61451c1: e85abc2a00 call 0x63f0e20
61451c6: e8a5bb2a00 call 0x63f0d70
61451cb: 488b442458 mov rax, qword ptr [rsp + 0x58]
61451d0: 64482b042528000000 sub rax, qword ptr fs:[0x28]
61451d9: 75eb jne 0x61451c6
61451db: 488d3df02230fa lea rdi, [rip - 0x5cfdd10]
61451e2: e8f9bb2a00 call 0x63f0de0
61451e7: 4c89ef mov rdi, r13
61451ea: 4c8d7c2430 lea r15, [rsp + 0x30]
61451ef: e952ffffff jmp 0x6145146
61451f4: f30f1efa endbr64 
61451f8: 4889c3 mov rbx, rax
61451fb: e9a6fdffff jmp 0x6144fa6
6145230: f30f1efa endbr64 
6145234: 4157 push r15
6145236: 4156 push r14
6145238: 4155 push r13
614523a: 4154 push r12
614523c: 4989f4 mov r12, rsi
614523f: 55 push rbp
6145240: 4889fd mov rbp, rdi
6145243: 53 push rbx
6145244: 4883ec58 sub rsp, 0x58
6145248: 4c8b36 mov r14, qword ptr [rsi]
614524b: 64488b042528000000 mov rax, qword ptr fs:[0x28]
6145254: 4889442448 mov qword ptr [rsp + 0x48], rax
6145259: 31c0 xor eax, eax
614525b: 488b4608 mov rax, qword ptr [rsi + 8]
614525f: 4c8d6c2430 lea r13, [rsp + 0x30]
6145264: 4c893424 mov qword ptr [rsp], r14
6145268: 488d58f8 lea rbx, [rax - 8]
614526c: 4c896c2420 mov qword ptr [rsp + 0x20], r13
6145271: 48895c2408 mov qword ptr [rsp + 8], rbx
6145276: 4d85f6 test r14, r14
6145279: 7509 jne 0x6145284
614527b: 4885db test rbx, rbx
614527e: 0f8566010000 jne 0x61453ea
6145284: 48895c2410 mov qword ptr [rsp + 0x10], rbx
6145289: 4883fb0f cmp rbx, 0xf
614528d: 0f87cd000000 ja 0x6145360
6145293: 4883fb01 cmp rbx, 1
6145297: 0f85a3000000 jne 0x6145340
614529d: 410fb606 movzx eax, byte ptr [r14]
61452a1: 4c8d7c2420 lea r15, [rsp + 0x20]
61452a6: 88442430 mov byte ptr [rsp + 0x30], al
61452aa: 4c89e8 mov rax, r13
61452ad: 48895c2428 mov qword ptr [rsp + 0x28], rbx
61452b2: 4c89fe mov rsi, r15
61452b5: 4889ef mov rdi, rbp
61452b8: c6041800 mov byte ptr [rax + rbx], 0
61452bc: 488b4500 mov rax, qword ptr [rbp]
61452c0: ff90a8000000 call qword ptr [rax + 0xa8]
61452c6: 488b442428 mov rax, qword ptr [rsp + 0x28]
61452cb: 488b542420 mov rdx, qword ptr [rsp + 0x20]
61452d0: 4839442408 cmp qword ptr [rsp + 8], rax
61452d5: 722b jb 0x6145302
61452d7: 488b4d20 mov rcx, qword ptr [rbp + 0x20]
61452db: 488d5c2410 lea rbx, [rsp + 0x10]
61452e0: 488d7d20 lea rdi, [rbp + 0x20]
61452e4: 4889e6 mov rsi, rsp
61452e7: 488b4910 mov rcx, qword ptr [rcx + 0x10]
61452eb: 4889542410 mov qword ptr [rsp + 0x10], rdx
61452f0: 4889da mov rdx, rbx
61452f3: 4889442418 mov qword ptr [rsp + 0x18], rax
61452f8: ffd1 call rcx
61452fa: 85c0 test eax, eax
61452fc: 0f889e000000 js 0x61453a0
6145302: 488b7c2420 mov rdi, qword ptr [rsp + 0x20]
6145307: 4c39ef cmp rdi, r13
614530a: 740e je 0x614531a
614530c: 488b442430 mov rax, qword ptr [rsp + 0x30]
6145311: 488d7001 lea rsi, [rax + 1]
6145315: e866ba2a00 call 0x63f0d80
614531a: 488b442448 mov rax, qword ptr [rsp + 0x48]
614531f: 64482b042528000000 sub rax, qword ptr fs:[0x28]
6145328: 0f85d8000000 jne 0x6145406
614532e: 4883c458 add rsp, 0x58
6145332: 5b pop rbx
6145333: 5d pop rbp
6145334: 415c pop r12
6145336: 415d pop r13
6145338: 415e pop r14
614533a: 415f pop r15
614533c: c3 ret 
614533d: 0f1f00 nop dword ptr [rax]
6145340: 4885db test rbx, rbx
6145343: 0f85de000000 jne 0x6145427
6145349: 4c89e8 mov rax, r13
614534c: 4c8d7c2420 lea r15, [rsp + 0x20]
6145351: e957ffffff jmp 0x61452ad
6145356: 662e0f1f840000000000 nop word ptr cs:[rax + rax]
6145360: 4c8d7c2420 lea r15, [rsp + 0x20]
6145365: 488d742410 lea rsi, [rsp + 0x10]
614536a: 31d2 xor edx, edx
614536c: 4c89ff mov rdi, r15
614536f: e89cba2a00 call 0x63f0e10
6145374: 4889442420 mov qword ptr [rsp + 0x20], rax
6145379: 4889c7 mov rdi, rax
614537c: 488b442410 mov rax, qword ptr [rsp + 0x10]
6145381: 4889442430 mov qword ptr [rsp + 0x30], rax
6145386: 4889da mov rdx, rbx
6145389: 4c89f6 mov rsi, r14
614538c: e8cfb62a00 call 0x63f0a60
6145391: 488b5c2410 mov rbx, qword ptr [rsp + 0x10]
6145396: 488b442420 mov rax, qword ptr [rsp + 0x20]
614539b: e90dffffff jmp 0x61452ad
61453a0: 488d0504af82fa lea rax, [rip - 0x57d50fc]
61453a7: 0fb600 movzx eax, byte ptr [rax]
61453aa: 480d00ffffff or rax, 0xffffffffffffff00
61453b0: 4889442410 mov qword ptr [rsp + 0x10], rax
61453b5: 48b8ffffffffffffff3f movabs rax, 0x3fffffffffffffff
61453bf: 482b442428 sub rax, qword ptr [rsp + 0x28]
61453c4: 4883f807 cmp rax, 7
61453c8: 7641 jbe 0x614540b
61453ca: ba08000000 mov edx, 8
61453cf: 4889de mov rsi, rbx
61453d2: 4c89ff mov rdi, r15
61453d5: e866bb2a00 call 0x63f0f40
61453da: 4c89fe mov rsi, r15
61453dd: 4c89e7 mov rdi, r12
61453e0: e8ebbd2a00 call 0x63f11d0
61453e5: e918ffffff jmp 0x6145302
61453ea: 488b442448 mov rax, qword ptr [rsp + 0x48]
61453ef: 64482b042528000000 sub rax, qword ptr fs:[0x28]
61453f8: 750c jne 0x6145406
61453fa: 488d3d97de81fa lea rdi, [rip - 0x57e2169]
6145401: e81aba2a00 call 0x63f0e20
6145406: e865b92a00 call 0x63f0d70
614540b: 488b442448 mov rax, qword ptr [rsp + 0x48]
6145410: 64482b042528000000 sub rax, qword ptr fs:[0x28]
6145419: 75eb jne 0x6145406
614541b: 488d3db02030fa lea rdi, [rip - 0x5cfdf50]
6145422: e8b9b92a00 call 0x63f0de0
6145427: 4c89ef mov rdi, r13
614542a: 4c8d7c2420 lea r15, [rsp + 0x20]
614542f: e952ffffff jmp 0x6145386
6145434: f30f1efa endbr64 
6145438: 4889c3 mov rbx, rax
614543b: e9c0fdffff jmp 0x6145200
6144fa6: 4c89ff mov rdi, r15
6144fa9: e802be2a00 call 0x63f0db0
6144fae: 488b442458 mov rax, qword ptr [rsp + 0x58]
6144fb3: 64482b042528000000 sub rax, qword ptr fs:[0x28]
6144fbc: 7508 jne 0x6144fc6
6144fbe: 4889df mov rdi, rbx
6144fc1: e88aba2a00 call 0x63f0a50
6144fc6: e8a5bd2a00 call 0x63f0d70
6145200: 4c89ff mov rdi, r15
6145203: e8a8bb2a00 call 0x63f0db0
6145208: 488b442448 mov rax, qword ptr [rsp + 0x48]
614520d: 64482b042528000000 sub rax, qword ptr fs:[0x28]
6145216: 7508 jne 0x6145220
6145218: 4889df mov rdi, rbx
614521b: e830b82a00 call 0x63f0a50
6145220: e84bbb2a00 call 0x63f0d70
