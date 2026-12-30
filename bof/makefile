CC64 := x86_64-w64-mingw32-gcc
STRIP64 := x86_64-w64-mingw32-strip
CFLAGS := -c -Os -std=gnu11 -fms-extensions -fdollars-in-identifiers \
	-fno-builtin -fno-stack-protector -mno-red-zone \
	-Wno-incompatible-pointer-types -Wno-int-conversion -Wno-unused-parameter

# Optional: Maelstrom CoffeeLdr audit helper (used automatically when built inside a Maelstrom checkout)
MAELSTROM_ROOT ?= $(abspath $(CURDIR)/../..)
AUDIT_SCRIPT := $(MAELSTROM_ROOT)/tools/bof_audit.py

.PHONY: all clean audit

all: ObjectFiles/downdate.x64.o

ObjectFiles/downdate.x64.o: src/downdate.c
	mkdir -p ObjectFiles
	$(CC64) $(CFLAGS) -I include -o $@ src/downdate.c
	@if [ -f "$(AUDIT_SCRIPT)" ]; then \
		python3 "$(AUDIT_SCRIPT)" $@; \
	else \
		$(STRIP64) --strip-unneeded $@; \
		echo "Built $@ (run make audit if you have tools/bof_audit.py)"; \
	fi

audit:
	@if [ -f "$(AUDIT_SCRIPT)" ]; then \
		python3 "$(AUDIT_SCRIPT)" --audit-only ObjectFiles/downdate.x64.o; \
	else \
		echo "bof_audit.py not found (set MAELSTROM_ROOT=/path/to/maelstrom)"; exit 1; \
	fi

clean:
	rm -f ObjectFiles/*.o
