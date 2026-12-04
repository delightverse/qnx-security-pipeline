# Build the on-target QNX tests. Run after sourcing qnxsdp-env.sh (or `qnxenv`).
#   make -C tests/qnx            -> out/qnx-tests/x86_64/
#   make -C tests/qnx ARCH=aarch64le
ARCH   ?= x86_64
OUT    ?= ../../out/qnx-tests/$(ARCH)
CC     := qcc
CFLAGS := -Vgcc_nto$(ARCH) -std=gnu11 -O2 -Wall -Wextra -Werror -Wconversion -Wshadow
TESTS  := msgpass_test

all: $(addprefix $(OUT)/,$(TESTS))

$(OUT)/%: %.c | $(OUT)
	$(CC) $(CFLAGS) -o $@ $< -lc

$(OUT):
	mkdir -p $@

clean:
	rm -rf $(OUT)

.PHONY: all clean
