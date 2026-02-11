/* CWE-665: Improper Initialization */
#include <stdio.h>
#include <string.h>

static void cwe_665_test1(void) {
    char str[20];
    printf("[CWE-665 Test 1] strcat on uninitialized buffer\n");
    strcat(str, "hello world"); /* str not initialized, strcat expects null-terminated */
    printf("  %s\n", str);
}

void run_cwe_665(int test_nr) {
    switch (test_nr) {
        case 1: cwe_665_test1(); break;
        default:
            printf("CWE-665: Test 1 available\n");
            printf("  1: strcat on uninitialized buffer\n");
            break;
    }
}
