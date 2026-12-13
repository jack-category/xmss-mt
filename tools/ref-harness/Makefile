# Builds the XMSS reference harness against a checkout of xmss-reference.
#
#   ./fetch-xmss-reference.sh /path/to/xmss-reference
#   make XMSS_REF=/path/to/xmss-reference [BUILD=/path/to/build]
#
# Targets:
#   $(BUILD)/xmss-ref-harness   the harness (see README.md)
#   $(BUILD)/upstream-vectors   upstream test/vectors.c, unmodified (prints
#                               SHAKE128-truncated digests of pk/sig/WOTS)
#   $(BUILD)/fastcore-seq       signs consecutive indices with the BDS core
#                               (xmss_core_fast.c), for core-vs-core checks
#   check                       quick self-test (seconds)

XMSS_REF ?= $(CURDIR)/xmss-reference
BUILD    ?= $(CURDIR)/build
CC       ?= cc
CFLAGS   ?= -O3 -g
WARN     := -Wall -Wextra -Wno-unused-function -Wno-sign-compare
LDLIBS   := -lcrypto

# wots.c, xmss_commons.c and xmss_core.c are #included by harness.c (they
# define static helpers we need), so they are not in this list.
REF_LINKED := params.c hash.c fips202.c hash_address.c randombytes.c xmss.c utils.c
REF_ALL    := $(REF_LINKED) wots.c xmss_commons.c xmss_core.c
REF_FAST   := $(filter-out randombytes.c,$(REF_LINKED)) wots.c xmss_commons.c xmss_core_fast.c

HARNESS := $(BUILD)/xmss-ref-harness

all: $(HARNESS) $(BUILD)/upstream-vectors $(BUILD)/fastcore-seq

$(BUILD):
	mkdir -p $@

$(HARNESS): harness.c $(addprefix $(XMSS_REF)/,$(REF_ALL)) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) -I$(XMSS_REF) -o $@ harness.c \
		$(addprefix $(XMSS_REF)/,$(REF_LINKED)) $(LDLIBS)

$(BUILD)/upstream-vectors: $(XMSS_REF)/test/vectors.c | $(BUILD)
	$(CC) $(CFLAGS) -DXMSSMT -I$(XMSS_REF) -o $@ $< \
		$(addprefix $(XMSS_REF)/,$(REF_ALL)) $(LDLIBS)

$(BUILD)/fastcore-seq: fastcore_seq.c $(addprefix $(XMSS_REF)/,$(REF_FAST)) | $(BUILD)
	$(CC) $(CFLAGS) $(WARN) -I$(XMSS_REF) -o $@ fastcore_seq.c \
		$(addprefix $(XMSS_REF)/,$(REF_FAST)) $(LDLIBS)

check: $(HARNESS)
	$(HARNESS) prims > /dev/null
	$(HARNESS) wots --param XMSSMT-SHA2_60/6_256 --layer 3 --tree 12345 --ots 77 > /dev/null
	$(HARNESS) sign --param XMSSMT-SHA2_20/4_256 --idx 33 --msg 25 > $(BUILD)/check-sig.json
	@echo "harness self-check OK"

clean:
	rm -rf $(BUILD)

.PHONY: all check clean
