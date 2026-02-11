/* CWE-134: Use of Externally-Controlled Format String */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* --- test1: printf(string) format string + memcpy overflow --- */
static void cwe134_printWrapper(char *string) {
    printf(string);
}

static void cwe_134_test1(void) {
    char buf[5012];
    /* Hardcoded demo input */
    char *input = "%x %x %x %x %x %x %x %x";
    printf("[CWE-134 Test 1] Format String via printf(string)\n");
    printf("  Demo input: \"%s\"\n", input);
    memcpy(buf, input, strlen(input) + 1);
    cwe134_printWrapper(input);
    printf("\n");
}

/* --- test2: snprintf format string --- */
static void cwe_134_test2(void) {
    char buf[100];
    int x = 1;
    /* Hardcoded demo input */
    char *input = "AAAA %08x %08x %08x %08x %08x";
    printf("[CWE-134 Test 2] Format String via snprintf\n");
    printf("  Demo input: \"%s\"\n", input);
    snprintf(buf, sizeof buf, input);
    buf[sizeof buf - 1] = 0;
    printf("Buffer size is: (%lu) \n Data input: %s \n", strlen(buf), buf);
    printf("X equals: %d in hex: %#x\n Memory address for x: (%p) \n", x, x, &x);
}

void run_cwe_134(int test_nr) {
    switch (test_nr) {
        case 1: cwe_134_test1(); break;
        case 2: cwe_134_test2(); break;
        default:
            printf("CWE-134: Tests 1-2 available\n");
            printf("  1: printf(string) format string\n");
            printf("  2: snprintf format string\n");
            break;
    }
}
