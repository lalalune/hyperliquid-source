586ad10: 53 push rbx
586ad11: 4883ec50 sub rsp, 0x50
586ad15: 4889fb mov rbx, rdi
586ad18: 4088742439 mov byte ptr [rsp + 0x39], sil
586ad1d: c644243800 mov byte ptr [rsp + 0x38], 0
586ad22: 488d442407 lea rax, [rsp + 7]
586ad27: 4889442408 mov qword ptr [rsp + 8], rax
586ad2c: 488d05fd70c400 lea rax, [rip + 0xc470fd]
586ad33: 4889442410 mov qword ptr [rsp + 0x10], rax
586ad38: 488d442438 lea rax, [rsp + 0x38]
586ad3d: 4889442418 mov qword ptr [rsp + 0x18], rax
586ad42: 488b058751c700 mov rax, qword ptr [rip + 0xc75187]
586ad49: 4889442420 mov qword ptr [rsp + 0x20], rax
586ad4e: 488d442408 lea rax, [rsp + 8]
586ad53: 4889442428 mov qword ptr [rsp + 0x28], rax
586ad58: 488d0511c2f3ff lea rax, [rip - 0xc3def]
586ad5f: 4889442430 mov qword ptr [rsp + 0x30], rax
586ad64: 488d350f43befa lea rsi, [rip - 0x541bcf1]
586ad6b: 488d542418 lea rdx, [rsp + 0x18]
586ad70: e81b7502ff call 0x4892290
586ad75: 48c7432804000000 mov qword ptr [rbx + 0x28], 4
586ad7d: 4889d8 mov rax, rbx
586ad80: 4883c450 add rsp, 0x50
586ad84: 5b pop rbx
586ad85: c3 ret
