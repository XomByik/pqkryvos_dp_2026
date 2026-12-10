#include <stdarg.h>
#include <stdio.h>

/*
 * OpenSSL-x64-hybridCRT (libcrypto.a) odkazuje na __imp__vsnprintf,
 * ktory novsie UCRT v MinGW-w64 neexportuje priamo.
 */
int __cdecl pq_vsnprintf_compat(char *buf,
                                size_t count,
                                const char *fmt,
                                va_list ap) {
    return vsnprintf(buf, count, fmt, ap);
}

int(__cdecl *__imp__vsnprintf)(char *, size_t, const char *, va_list) =
    pq_vsnprintf_compat;
