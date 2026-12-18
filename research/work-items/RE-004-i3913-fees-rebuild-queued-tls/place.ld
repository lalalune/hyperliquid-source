/* MIT. Wrapper placement only. The helper remains an external target address. */
ENTRY(queued_tls)
SECTIONS {
  . = 0x3ced370;
  .text : { *(.text.queued_tls) }
  . = ALIGN(0x1000);
  .tbss : { *(.tbss.QUEUED_TLS) }
  /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}
