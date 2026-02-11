/* CWE-195: Signed to Unsigned Conversion Error */
#include <stdio.h>

static unsigned int cwe195_amount(int y) { return y; }

static void cwe_195_test1(void) {
    unsigned int amoun;
    int value = -300;
    printf("[CWE-195 Test 1] Signed to Unsigned Conversion\n");
    amoun = cwe195_amount(value);
    printf("  value (signed): %d\n", value);
    printf("  amount (unsigned): %u\n", amoun);
}

void run_cwe_195(int test_nr) {
    switch (test_nr) {
        case 1: cwe_195_test1(); break;
        default:
            printf("CWE-195: Test 1 available\n");
            printf("  1: Signed to Unsigned Conversion\n");
            break;
    }
}
