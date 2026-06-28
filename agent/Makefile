CC = gcc
CFLAGS = -Wall -Wextra -std=c11 -D_DEFAULT_SOURCE -Iinclude -g
SRC = $(filter-out src/main.c, $(wildcard src/*.c))
OBJ = $(SRC:src/%.c=build/%.o)
MAIN_OBJ = build/main.o
TARGET = build/edr-agent

.PHONY: all clean test

all: $(TARGET)

$(TARGET): $(MAIN_OBJ) $(OBJ)
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

build/%.o: src/%.c
	@mkdir -p build
	$(CC) $(CFLAGS) -c -o $@ $<

test: build/test_json_writer build/test_config build/test_log_watcher
	./build/test_json_writer
	./build/test_config
	./build/test_log_watcher

build/test_json_writer: tests/test_json_writer.c src/json_writer.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

build/test_config: tests/test_config.c src/config.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

build/test_log_watcher: tests/test_log_watcher.c src/log_watcher.c
	@mkdir -p build
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -rf build
