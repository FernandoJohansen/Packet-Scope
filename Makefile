# Build variants live side by side in build/<compiler>/<variant>, so switching
# between gcc and clang, or between release and ASan, never mixes objects.
CC      ?= cc
VARIANT ?= release
PREFIX  ?= /usr/local
FUZZ_TIME ?= 60

BUILD := build/$(notdir $(firstword $(CC)))/$(VARIANT)
BIN   := $(BUILD)/pktscope

# libpcap's headers use u_int and friends, which glibc hides under strict
# -std=c17 unless _DEFAULT_SOURCE is defined.
CPPFLAGS += -Iinclude -D_DEFAULT_SOURCE
WARNINGS := -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Werror
CFLAGS_COMMON := -std=c17 $(WARNINGS) -g
SANITIZE := -fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer

ifeq ($(VARIANT),release)
# -U first: some distributions predefine _FORTIFY_SOURCE in the compiler.
VARIANT_CFLAGS  := -O2 -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fPIE
VARIANT_LDFLAGS := -pie
else ifeq ($(VARIANT),debug)
VARIANT_CFLAGS  := -O0 -g3
else ifeq ($(VARIANT),asan)
VARIANT_CFLAGS  := -O1 $(SANITIZE)
VARIANT_LDFLAGS := $(SANITIZE)
else
$(error unknown VARIANT '$(VARIANT)')
endif

ALL_CFLAGS  = $(CPPFLAGS) $(CFLAGS_COMMON) $(VARIANT_CFLAGS) $(CFLAGS)
ALL_LDFLAGS = $(VARIANT_LDFLAGS) $(LDFLAGS)
LDLIBS     += -lpcap

SRCS     := $(sort $(wildcard src/*.c))
OBJS     := $(SRCS:src/%.c=$(BUILD)/src/%.o)
LIB_OBJS := $(filter-out $(BUILD)/src/main.o,$(OBJS))
TESTS    := $(patsubst tests/%.c,$(BUILD)/tests/%,$(sort $(wildcard tests/test_*.c)))
PCAPS    := $(BUILD)/pcaps
SIGNAL_BIN := $(BUILD)/tests/signal_after_close
FUZZERS  := decode dns
FUZZ_BUILD := build/fuzz

.PHONY: all debug test asan fuzz corpus format check-format clean install check bench
.SECONDARY:

all: $(BIN)
	@cmp -s $(BIN) pktscope || cp $(BIN) pktscope

debug:
	$(MAKE) VARIANT=debug build/$(notdir $(firstword $(CC)))/debug/pktscope

test: check

asan:
	$(MAKE) VARIANT=asan check

$(BIN): $(OBJS)
	$(CC) $(ALL_LDFLAGS) $^ $(LDLIBS) -o $@

$(BUILD)/src/%.o: src/%.c
	@mkdir -p $(@D)
	$(CC) $(ALL_CFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/tests/%.o: tests/%.c
	@mkdir -p $(@D)
	$(CC) $(ALL_CFLAGS) -MMD -MP -c $< -o $@

$(BUILD)/tests/%: $(BUILD)/tests/%.o $(LIB_OBJS)
	$(CC) $(ALL_LDFLAGS) $^ $(LDLIBS) -o $@

# pktscope itself, except that pcap_close is intercepted to deliver a signal.
$(SIGNAL_BIN): $(SIGNAL_BIN).o $(OBJS)
	$(CC) $(ALL_LDFLAGS) -Wl,--wrap=pcap_close $^ $(LDLIBS) -o $@

$(PCAPS)/.stamp: tests/gen_pcaps.py
	@mkdir -p $(PCAPS)
	python3 tests/gen_pcaps.py $(PCAPS)
	@touch $@

# One target per test program, so that `make -j` runs them side by side.
RUN_TESTS := $(TESTS:%=%.run)

check: $(RUN_TESTS) run-integration

.PHONY: run-integration $(RUN_TESTS)
$(RUN_TESTS): %.run: % $(PCAPS)/.stamp
	@$< $(PCAPS)

run-integration: $(BIN) $(SIGNAL_BIN) $(PCAPS)/.stamp
	@python3 tests/integration.py $(BIN) $(PCAPS)

# Fuzzing always uses clang: libFuzzer ships with it.
$(FUZZ_BUILD)/fuzz_%: fuzz/fuzz_%.c src/%.c $(wildcard include/*.h)
	@mkdir -p $(@D)
	clang $(CPPFLAGS) $(CFLAGS_COMMON) -O1 $(SANITIZE) -fsanitize=fuzzer \
		$(filter %.c,$^) -o $@

# New inputs go to build/fuzz/corpus-*, so the committed seeds stay small. With
# `make -j2 fuzz` the targets run side by side.
fuzz: $(FUZZERS:%=run-fuzz-%)

.PHONY: $(FUZZERS:%=run-fuzz-%)
$(FUZZERS:%=run-fuzz-%): run-fuzz-%: $(FUZZ_BUILD)/fuzz_%
	@mkdir -p $(FUZZ_BUILD)/corpus-$*
	$< -max_total_time=$(FUZZ_TIME) -max_len=2048 -timeout=5 -print_final_stats=1 \
		-artifact_prefix=$(FUZZ_BUILD)/$*- $(FUZZ_BUILD)/corpus-$* fuzz/corpus/$*

corpus:
	python3 tests/gen_pcaps.py --corpus fuzz/corpus

bench: $(BIN)
	@test -f build/bench.pcap || python3 tests/gen_pcaps.py --bench build/bench.pcap
	@python3 tests/bench.py $(BIN) build/bench.pcap

format:
	clang-format -i src/*.c include/*.h tests/*.c tests/*.h fuzz/*.c

check-format:
	clang-format --dry-run -Werror src/*.c include/*.h tests/*.c tests/*.h fuzz/*.c

install: all
	install -Dm755 pktscope $(DESTDIR)$(PREFIX)/bin/pktscope

clean:
	rm -rf build pktscope

# Without this, a killed or failed command could leave a target that looks done.
.DELETE_ON_ERROR:

-include $(OBJS:.o=.d) $(TESTS:=.d) $(SIGNAL_BIN).d
