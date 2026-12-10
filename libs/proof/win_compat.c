#include <stddef.h>

/*
 * MinGW-w64 UCRT zatial neposkytuje C23 funkciu memset_explicit,
 * ktoru vyzaduje staticka kniznica libsodium.a.
 */
void *memset_explicit(void *s, int c, size_t n) {
    volatile unsigned char *p = (volatile unsigned char *)s;
    while (n--)
        *p++ = (unsigned char)c;
    return s;
}
