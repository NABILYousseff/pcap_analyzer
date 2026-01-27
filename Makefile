CC = gcc
CFLAGS = -O0 -g -Iinclude -D_DEFAULT_SOURCE
LDFLAGS = -lpcap

# Directories
SRC_DIR = src
BUILD_DIR = build
BIN_DIR = bin

# Source files - Automatically detect all .c files in src/
SRCS = $(wildcard $(SRC_DIR)/*.c)

# Object files - Map src/%.c to build/%.o
OBJS = $(patsubst $(SRC_DIR)/%.c, $(BUILD_DIR)/%.o, $(SRCS))

# Final Binary
TARGET = $(BIN_DIR)/nexalto_analyzer

# Phony Targets
.PHONY: all clean directories

all: directories $(TARGET)

# Ensure output directories exist
directories:
	@mkdir -p $(BUILD_DIR) $(BIN_DIR)

# Link the binary
$(TARGET): $(OBJS)
	$(CC) $(CFLAGS) -o $@ $(OBJS) $(LDFLAGS)

# Compile source files into object files
$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c
	$(CC) $(CFLAGS) -c $< -o $@

# Clean up build artifacts
clean:
	rm -rf $(BUILD_DIR) $(BIN_DIR)
