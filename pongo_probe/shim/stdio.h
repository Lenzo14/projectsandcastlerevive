#ifndef _SHIM_STDIO_H_
#define _SHIM_STDIO_H_
#include <stdarg.h>
#include <stddef.h>
#ifndef EOF
#define EOF (-1)
#endif
typedef struct __sFILE FILE;
extern FILE *stdin, *stdout, *stderr;
int printf(const char *fmt, ...);
int iprintf(const char *fmt, ...);
int snprintf(char *str, size_t size, const char *fmt, ...);
int vsnprintf(char *str, size_t size, const char *fmt, va_list ap);
int puts(const char *s);
#ifndef iprintf
#define iprintf printf
#endif
#endif
