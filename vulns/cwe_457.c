/* CWE-457: Use of Uninitialized Variable */
#include <stdio.h>

static void cwe_457_test1(void) {
    int x, y;
    printf("[CWE-457 Test 1] Use of Uninitialized Variable\n");
    /* y is uninitialized, x = y + 1 uses garbage value */
    x = y + 1;
    printf("  x = y + 1 = %d (y was uninitialized)\n", x);
}

void run_cwe_457(int test_nr) {
    switch (test_nr) {
        case 1: cwe_457_test1(); break;
        default:
            printf("CWE-457: Test 1 available\n");
            printf("  1: Uninitialized variable\n");
            break;
    }
}
