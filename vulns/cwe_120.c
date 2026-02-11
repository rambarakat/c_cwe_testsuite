/* CWE-120: Buffer Copy without Checking Size of Input */
#include <stdio.h>
#include <string.h>

static void cwe_120_test1(void) {
    char last_name[20];
    char *input = "ThisIsAVeryLongLastNameThatOverflowsTheBuffer";
    printf("[CWE-120 Test 1] Buffer copy without size check (strcpy)\n");
    printf("  Copying %zu-byte string into 20-byte buffer...\n", strlen(input));
    strcpy(last_name, input);
}

void run_cwe_120(int test_nr) {
    switch (test_nr) {
        case 1: cwe_120_test1(); break;
        default:
            printf("CWE-120: Test 1 available\n");
            printf("  1: strcpy without size check\n");
            break;
    }
}
