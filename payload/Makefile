CC := gcc
CFLAGS := -Wall -Wextra -Wpedantic

all: payload.so

%.so: %.c *.h
	${CC} $< -o $@ -shared -fPIC ${CFLAGS}
