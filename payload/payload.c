#include <stdio.h>
#include <sys/types.h>
#include <stdint.h>
#include <errno.h>
#include <string.h>
#include <unistd.h>
#include <sys/ioctl.h>
#include <sys/wait.h>

#include "eac.h"

char eac_module_init(struct eac_init_ctx *ctx, int *err) {
	(void)ctx;
	*err = 0;
	return 1; // success
}

void eac_module_shutdown(void) {
	// nop
}

void eac_module_msg(struct eac_msg_hdr *msg, pid_t pid, int flags_maybe, uint32_t magic_idk) {
	(void)pid;
	(void)flags_maybe;
	(void)magic_idk;

	if (msg->tag == EAC_MSG_PASS_FD) {
		struct eac_msg_passfd *m = (struct eac_msg_passfd*)msg;

		pid_t mid = fork();
		if (mid == 0) {
			if (fork() == 0) {
				setsid();
				ioctl(m->fd, TIOCSCTTY, 0);
				dup2(m->fd, 0);
				dup2(m->fd, 1);
				dup2(m->fd, 2);
				if (m->fd > 2)
					close(m->fd);
				char *argv[] = {m->data->body, NULL};
				execve(m->data->body, argv, NULL);
				_exit(127);
			}
			_exit(0);
		}

		waitpid(mid, NULL, 0);
		close(m->fd);

		*m->out = 0;
	}
}

