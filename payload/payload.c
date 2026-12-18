#include <stdio.h>
#include <sys/types.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>

// "init"
char a(void *ctx, int *err) {
	(void)ctx;
	FILE *f = fopen("/tmp/hello", "w");
	if (!f) {
		perror("fopen");
		*err = errno;
		return 0;
	}
	fwrite("hello\n", 1, strlen("hello\n"), f);
	fclose(f);
	*err = 0;
	return 1;
}

// "shutdown" (called before module unload)
void b(void) {
	// nop
}

// "send message"
void c(void *msg, pid_t pid, int flags_maybe, uint32_t magic_idk) {
	(void)msg;
	(void)pid;
	(void)flags_maybe;
	(void)magic_idk;
}

