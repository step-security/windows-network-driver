# User-mode tests for the driver's parser (snparse.c).
#   make test        unit tests under AddressSanitizer + UBSan
#   make fuzz        mutation fuzzing (standalone loop; works without libFuzzer)
#   make libfuzzer   libFuzzer build (needs clang with -fsanitize=fuzzer)
CC ?= cc
SAN = -fsanitize=address,undefined -fno-omit-frame-pointer -fno-sanitize-recover=all
CFLAGS += -std=c11 -O1 -g -Wall -Wextra -Werror $(SAN)

test: snparse_test
	./snparse_test

fuzz: snparse_fuzz
	./snparse_fuzz $(or $(ITERS),2000000)

snparse_test: snparse_test.c ../snparse.c ../snparse.h
	$(CC) $(CFLAGS) -o $@ snparse_test.c ../snparse.c

snparse_fuzz: snparse_fuzz.c ../snparse.c ../snparse.h
	$(CC) $(CFLAGS) -DSN_STANDALONE_FUZZ -o $@ snparse_fuzz.c ../snparse.c

libfuzzer: snparse_fuzz.c ../snparse.c ../snparse.h
	clang -std=c11 -O1 -g -fsanitize=fuzzer,address,undefined -o snparse_libfuzzer snparse_fuzz.c ../snparse.c

clean:
	rm -f snparse_test snparse_fuzz snparse_libfuzzer

.PHONY: test fuzz libfuzzer clean
