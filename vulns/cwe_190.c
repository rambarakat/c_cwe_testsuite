/* CWE-190: Integer Overflow or Wraparound */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void cwe_190_test1(void) {
    char *buf;
    int len;
    printf("[CWE-190 Test 1] Integer Overflow in malloc\n");
    /* Hardcoded negative value: passes the > 8000 check but wraps when cast to size_t */
    len = -1;
    if (len > 8000) { printf("  len > 8000, aborted.\n"); return; }
    printf("  len = %d, malloc(%d)...\n", len, len);
    buf = malloc(len);
    printf("  malloc(%d) returned: %p\n", len, (void *)buf);
    /* len as size_t is huge (4294967295), malloc likely fails or allocates enormous block */
}

void run_cwe_190(int test_nr) {
    switch (test_nr) {
        case 1: cwe_190_test1(); break;
        default:
            printf("CWE-190: Test 1 available\n");
            printf("  1: Negative len in malloc\n");
            break;
    }
}
