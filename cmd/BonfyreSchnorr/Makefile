CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra -Werror -std=c11
CFLAGS += -D_POSIX_C_SOURCE=200809L -I../../lib/libbonfyre/include -I../../vendor/secp256k1-20261209/secp256k1-0.8.0/include
ROOT := ../..
SECP := $(ROOT)/vendor/secp256k1-20261209/secp256k1-0.8.0/build-static/lib/libsecp256k1.a
TARGET := bonfyre-schnorr
.PHONY: all test clean
all: $(TARGET)
$(TARGET): src/main.c $(ROOT)/lib/libbonfyre/src/bf_sha256.c $(SECP)
	$(CC) $(CFLAGS) -o $@ src/main.c $(ROOT)/lib/libbonfyre/src/bf_sha256.c $(SECP)
test: $(TARGET)
	bash ./tests/smoke.sh ./$(TARGET)
clean:
	rm -f $(TARGET)
