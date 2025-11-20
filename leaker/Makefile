# Variables
CC = gcc
CFLAGS = -Wall -O2
SRC = poc.c leaker.c
OUT = poc

# Default target
all: $(OUT)

$(OUT): $(SRC)
	$(CC) $(CFLAGS) -o $(OUT) $(SRC)

# Clean up build artifacts
clean:
	rm -f $(OUT)

.PHONY: all clean

