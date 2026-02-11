/* CWE-476: NULL Pointer Dereference */
#include <stdio.h>
#include <stddef.h>

static void cwe_476_test1(void) {
    volatile int *p = NULL;
    printf("[CWE-476 Test 1] NULL Pointer Dereference\n");
    fflush(stdout);
    int val = *p; /* SIGSEGV */
    printf("  val = %d\n", val);
}

void run_cwe_476(int test_nr) {
    switch (test_nr) {
        case 1: cwe_476_test1(); break;
        default:
            printf("CWE-476: Test 1 available\n");
            printf("  1: NULL Pointer Dereference\n");
            break;
    }
}
