/* CWE-170: Improper Null Termination */
#include <stdio.h>
#include <string.h>

#define CWE170_MAXLEN 1024

static void cwe_170_test1(void) {
    char inputbuf[CWE170_MAXLEN];
    char pathbuf[CWE170_MAXLEN];
    printf("[CWE-170 Test 1] Improper Null Termination\n");
    /* Fill buffer with non-null data (simulates read() which does not null-terminate) */
    memset(inputbuf, 'A', CWE170_MAXLEN);
    printf("  Filled inputbuf with 1024 'A's (no null terminator)\n");
    strcpy(pathbuf, inputbuf); /* requires null terminated input - reads beyond buffer */
    printf("  pathbuf: %s\n", pathbuf);
}

void run_cwe_170(int test_nr) {
    switch (test_nr) {
        case 1: cwe_170_test1(); break;
        default:
            printf("CWE-170: Test 1 available\n");
            printf("  1: Missing null termination + strcpy\n");
            break;
    }
}
