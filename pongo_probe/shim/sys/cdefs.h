#ifndef _SYS_CDEFS_H_
#define _SYS_CDEFS_H_
#define __DARWIN_UNIX03 1
#ifdef __cplusplus
#define __BEGIN_DECLS extern "C" {
#define __END_DECLS }
#else
#define __BEGIN_DECLS
#define __END_DECLS
#endif
#define __dead2 __attribute__((__noreturn__))
#define __unused __attribute__((__unused__))
#define __printflike(fmtarg, firstvararg) __attribute__((__format__ (__printf__, fmtarg, firstvararg)))
#define __scanflike(fmtarg, firstvararg) __attribute__((__format__ (__scanf__, fmtarg, firstvararg)))
#endif
