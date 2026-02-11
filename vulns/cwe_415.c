/* CWE-415: Double Free */
#include <stdio.h>
#include <stdlib.h>

#define CWE415_SIZE 16

static void cwe_415_test1(void) {
    printf("[CWE-415 Test 1] Double Free\n");
    char *ptr = (char *)malloc(CWE415_SIZE);
    if (1) {
        free(ptr);
    }
    free(ptr); /* Double free! */
}

void run_cwe_415(int test_nr) {
    switch (test_nr) {
        case 1: cwe_415_test1(); break;
        default:
            printf("CWE-415: Test 1 available\n");
            printf("  1: Double Free\n");
            break;
    }
}
