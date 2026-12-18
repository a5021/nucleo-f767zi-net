CROSS   ?= arm-none-eabi-
CC      := $(CROSS)gcc
OBJCOPY := $(CROSS)objcopy
SIZE    := $(CROSS)size

TARGET  := f767
BUILD   := build
LDSCRIPT:= ld/f767zi.ld
SRCS_C  := $(wildcard src/*.c)
OBJS    := $(addprefix $(BUILD)/,$(notdir $(SRCS_C:.c=.o))) $(BUILD)/startup.o
DEPS    := $(OBJS:.o=.d)

CFLAGS  := -mcpu=cortex-m7 -mthumb -mfpu=fpv5-d16 -mfloat-abi=hard \
           -O2 -g3 -std=c11 -Wall -Wextra -Wshadow \
           -ffreestanding -fno-builtin -fno-common -Isrc -MMD -MP
ASFLAGS := -mcpu=cortex-m7 -mthumb -g3
LDFLAGS := -T $(LDSCRIPT) -nostdlib -nostartfiles \
           -Wl,--gc-sections -Wl,-Map=$(BUILD)/$(TARGET).map -Wl,--print-memory-usage

.PHONY: all clean flash flash-ocd size host-test

all: $(BUILD)/$(TARGET).elf $(BUILD)/$(TARGET).bin $(BUILD)/$(TARGET).hex

$(BUILD)/$(TARGET).elf: $(OBJS) $(LDSCRIPT)
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS)

$(BUILD)/%.o: src/%.c
	@mkdir -p $(BUILD)
	$(CC) $(CFLAGS) -c -o $@ $<

$(BUILD)/startup.o: src/startup.s
	@mkdir -p $(BUILD)
	$(CC) $(ASFLAGS) -c -o $@ $<

$(BUILD)/%.bin: $(BUILD)/%.elf
	$(OBJCOPY) -O binary $< $@

$(BUILD)/%.hex: $(BUILD)/%.elf
	$(OBJCOPY) -O ihex $< $@

flash: $(BUILD)/$(TARGET).elf
	pyocd flash -t stm32f767zi --format elf $<

flash-ocd: $(BUILD)/$(TARGET).elf
	openocd -f interface/stlink.cfg -f target/stm32f7x.cfg \
	  -c "program $< verify reset exit"

size: $(BUILD)/$(TARGET).elf
	$(SIZE) $<

host-test:
	@mkdir -p $(BUILD)
	cc -O1 -g -std=c11 -Wall -Wextra -Isrc \
	  host_tests/lineedit_test.c src/lineedit.c src/history.c -o $(BUILD)/lineedit_test
	$(BUILD)/lineedit_test
	cc -O1 -g -std=c11 -Wall -Wextra -Isrc \
	  host_tests/tftp_test.c src/net.c -o $(BUILD)/tftp_test
	$(BUILD)/tftp_test
	cc -O1 -g -std=c11 -Wall -Wextra -Isrc \
	  host_tests/tcp_test.c src/net.c -o $(BUILD)/tcp_test
	$(BUILD)/tcp_test
	cc -O1 -g -std=c11 -Wall -Wextra -Isrc \
	  host_tests/http_test.c src/net.c -o $(BUILD)/http_test
	$(BUILD)/http_test
	cc -O1 -g -std=c11 -Wall -Wextra -Isrc \
	  host_tests/net_test.c src/net.c -o $(BUILD)/net_test
	$(BUILD)/net_test

clean:
	rm -rf $(BUILD)

-include $(DEPS)
