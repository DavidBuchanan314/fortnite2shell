
#include <stdint.h>

enum EAC_MSG_TAG {
	EAC_MSG_PASS_FD = 0x10005
};

struct eac_msg_hdr {
	uint32_t size;
	uint32_t tag;
};

struct eac_msg_passfd {
	struct    eac_msg_hdr hdr;
	uint64_t  pid;
	struct {
		uint32_t subtype;
		uint32_t len;
		char body[0x400];
	}        *data;
	uint64_t *out;
	int       fd;
};

char eac_module_init(void *ctx, int *err) __asm__("a");
void eac_module_shutdown(void) __asm__("b");
void eac_module_msg(struct eac_msg_hdr *msg, pid_t pid, int flags_maybe, uint32_t magic_idk) __asm__("c");
