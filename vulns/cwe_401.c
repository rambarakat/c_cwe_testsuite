/* CWE-401: Missing Release of Memory after Effective Lifetime */
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>

#define CWE401_BLOCK_SIZE 16

static char *cwe401_getBlock(int fd) {
    char *buf = (char *)malloc(CWE401_BLOCK_SIZE);
    if (!buf) {
        return NULL;
    }
    if (read(fd, buf, CWE401_BLOCK_SIZE) != CWE401_BLOCK_SIZE) {
        /* Memory leak: buf not freed before returning NULL */
        return NULL;
    }
    return buf;
}

static void cwe_401_test1(void) {
    char *buff;
    int pipefd[2];
    printf("[CWE-401 Test 1] Memory Leak: getBlock returns NULL without free\n");
    /* Create a pipe and write less than 16 bytes to trigger the failed read */
    pipe(pipefd);
    write(pipefd[1], "short", 5);
    close(pipefd[1]); /* close write end so read gets only 5 bytes */
    buff = cwe401_getBlock(pipefd[0]);
    close(pipefd[0]);
    if (buff) {
        printf("  Read: %.16s\n", buff);
    } else {
        printf("  getBlock returned NULL (memory was NOT freed = leak)\n");
    }
}

void run_cwe_401(int test_nr) {
    switch (test_nr) {
        case 1: cwe_401_test1(); break;
        default:
            printf("CWE-401: Test 1 available\n");
            printf("  1: Memory leak on failed read\n");
            break;
    }
}
