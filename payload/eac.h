
#include <stdint.h>

enum EAC_MSG_TAG {
	EAC_MSG_PASS_FD = 0x10005
};

struct eac_msg {
	uint32_t size;
	uint32_t tag;
};

struct eac_msg_passfd {
	struct    eac_msg hdr;
	uint64_t  pid;
	struct {
		uint32_t subtype;
		uint32_t len;
		char body[0x400];
	}        *data;
	uint64_t *out;
	int       fd;
};

char a(void *ctx, int *err);
void b(void);
void c(struct eac_msg *msg, pid_t pid, int flags_maybe, uint32_t magic_idk);
