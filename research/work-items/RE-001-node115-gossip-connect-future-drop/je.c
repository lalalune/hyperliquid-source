void *mallocx(unsigned long s, int f){(void)f;extern void *malloc(unsigned long);return malloc(s);}
void sdallocx(void *p, unsigned long s, int f){(void)s;(void)f;extern void free(void*);free(p);}
