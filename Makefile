CC = gcc
CFLAGS = -Wall -Wextra -O2
TARGET = nat_server
SOURCES = main.c nat.c checksum.c

all: $(TARGET)

$(TARGET): $(SOURCES)
	$(CC) $(CFLAGS) -o $@ $^

clean:
	rm -f $(TARGET)

run: $(TARGET)
	sudo ./$(TARGET)

.PHONY: all clean run