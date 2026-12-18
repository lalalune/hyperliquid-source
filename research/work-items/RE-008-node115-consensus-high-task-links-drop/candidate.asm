
work/consensus-high-task-links/repro-a/release/task-links-drop:     file format elf64-x86-64


Disassembly of section .text:

000000000006de20 <_ZN4core3ptr47drop_in_place$LT$task_links_drop..TaskLinks$GT$17h088a3af2b0fe0d85E>:
   6de20:	41 56                	push   %r14
   6de22:	53                   	push   %rbx
   6de23:	50                   	push   %rax
   6de24:	48 89 fb             	mov    %rdi,%rbx
   6de27:	e8 34 08 00 00       	call   6e660 <_ZN4core3ptr97drop_in_place$LT$tokio..sync..mpsc..unbounded..UnboundedReceiver$LT$messages..model..Task$GT$$GT$17h8afc9c6c0da26355E>
   6de2c:	48 8b 43 08          	mov    0x8(%rbx),%rax
   6de30:	f0 48 ff 08          	lock decq (%rax)
   6de34:	75 0a                	jne    6de40 <_ZN4core3ptr47drop_in_place$LT$task_links_drop..TaskLinks$GT$17h088a3af2b0fe0d85E+0x20>
   6de36:	48 8d 7b 08          	lea    0x8(%rbx),%rdi
   6de3a:	ff 15 d0 63 05 00    	call   *0x563d0(%rip)        # c4210 <_DYNAMIC+0x550>
   6de40:	48 8d 7b 20          	lea    0x20(%rbx),%rdi
   6de44:	e8 07 fc ff ff       	call   6da50 <_ZN4core3ptr43drop_in_place$LT$messages..model..Links$GT$17h0953b0fe66f051ceE>
   6de49:	48 83 c3 70          	add    $0x70,%rbx
   6de4d:	48 89 df             	mov    %rbx,%rdi
   6de50:	48 83 c4 08          	add    $0x8,%rsp
   6de54:	5b                   	pop    %rbx
   6de55:	41 5e                	pop    %r14
   6de57:	e9 e4 f2 ff ff       	jmp    6d140 <_ZN4core3ptr127drop_in_place$LT$messages..model..Counted$LT$tokio..sync..mpsc..unbounded..UnboundedSender$LT$messages..model..Task$GT$$GT$$GT$17h7a132bd5e036b7e5E>
   6de5c:	49 89 c6             	mov    %rax,%r14
   6de5f:	eb 1c                	jmp    6de7d <_ZN4core3ptr47drop_in_place$LT$task_links_drop..TaskLinks$GT$17h088a3af2b0fe0d85E+0x5d>
   6de61:	49 89 c6             	mov    %rax,%r14
   6de64:	eb 20                	jmp    6de86 <_ZN4core3ptr47drop_in_place$LT$task_links_drop..TaskLinks$GT$17h088a3af2b0fe0d85E+0x66>
   6de66:	49 89 c6             	mov    %rax,%r14
   6de69:	48 8b 43 08          	mov    0x8(%rbx),%rax
   6de6d:	f0 48 ff 08          	lock decq (%rax)
   6de71:	75 0a                	jne    6de7d <_ZN4core3ptr47drop_in_place$LT$task_links_drop..TaskLinks$GT$17h088a3af2b0fe0d85E+0x5d>
   6de73:	48 8d 7b 08          	lea    0x8(%rbx),%rdi
   6de77:	ff 15 93 63 05 00    	call   *0x56393(%rip)        # c4210 <_DYNAMIC+0x550>
   6de7d:	48 8d 7b 20          	lea    0x20(%rbx),%rdi
   6de81:	e8 ca fb ff ff       	call   6da50 <_ZN4core3ptr43drop_in_place$LT$messages..model..Links$GT$17h0953b0fe66f051ceE>
   6de86:	48 83 c3 70          	add    $0x70,%rbx
   6de8a:	48 89 df             	mov    %rbx,%rdi
   6de8d:	e8 ae f2 ff ff       	call   6d140 <_ZN4core3ptr127drop_in_place$LT$messages..model..Counted$LT$tokio..sync..mpsc..unbounded..UnboundedSender$LT$messages..model..Task$GT$$GT$$GT$17h7a132bd5e036b7e5E>
   6de92:	4c 89 f7             	mov    %r14,%rdi
   6de95:	e8 d6 d8 04 00       	call   bb770 <_Unwind_Resume@plt>
   6de9a:	ff 15 88 61 05 00    	call   *0x56188(%rip)        # c4028 <_DYNAMIC+0x368>
