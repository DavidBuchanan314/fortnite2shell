CC := gcc
CFLAGS := -Wall -Wextra -Wpedantic

all: payload.so

%.so: %.c
	${CC} $< -o $@ -shared -fPIC ${CFLAGS}
