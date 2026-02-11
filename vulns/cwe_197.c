/* CWE-197: Numeric Truncation Error */
#include <stdio.h>

static void cwe_197_test1(void) {
    int intPrimitive;
    short shortPrimitive;
    printf("[CWE-197 Test 1] Numeric Truncation: int -> short\n");
    intPrimitive = (int)(~((int)0) ^ (1 << (sizeof(int) * 8 - 1)));
    shortPrimitive = intPrimitive;
    printf("  Int MAXINT: %d\n  Short MAXINT: %d\n", intPrimitive, shortPrimitive);
}

void run_cwe_197(int test_nr) {
    switch (test_nr) {
        case 1: cwe_197_test1(); break;
        default:
            printf("CWE-197: Test 1 available\n");
            printf("  1: Numeric Truncation int -> short\n");
            break;
    }
}
