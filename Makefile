CC      ?= afl-clang-fast
CFLAGS  += -O1 -g -fno-omit-frame-pointer -fsanitize=address
LDFLAGS += -fsanitize=address
TARGET  = target


SRCS    = main.c \
          vulns/cwe_20.c \
          vulns/cwe_119.c \
          vulns/cwe_120.c \
          vulns/cwe_125.c \
          vulns/cwe_134.c \
          vulns/cwe_170.c \
          vulns/cwe_190.c \
          vulns/cwe_193.c \
          vulns/cwe_195.c \
          vulns/cwe_197.c \
          vulns/cwe_369.c \
          vulns/cwe_401.c \
          vulns/cwe_415.c \
          vulns/cwe_416.c \
          vulns/cwe_457.c \
          vulns/cwe_476.c \
          vulns/cwe_665.c

all: $(TARGET)

$(TARGET): $(SRCS) vulns.h
	$(CC) $(CFLAGS) -o $(TARGET) $(SRCS) $(LDFLAGS)
	
asan: $(SRCS) vulns.h
	$(CC) -fsanitize=address -g -fno-omit-frame-pointer -w -o $(TARGET) $(SRCS)

clean:
	rm -f $(TARGET)

.PHONY: all clean
