/* CWE-416: Use After Free */
#include <stdio.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>

#define CWE416_BUFSIZER1 512
#define CWE416_BUFSIZER2 ((CWE416_BUFSIZER1 / 2) - 8)

/* --- test1: write to freed pointer (heap reuse) --- */
static void cwe_416_test1(void) {
    char *buf1R1;
    char *buf2R1;
    char *buf2R2;
    char *buf3R2;
    /* Hardcoded demo input */
    char *input = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    printf("[CWE-416 Test 1] Use After Free: write to freed heap pointer\n");
    buf1R1 = (char *)malloc(CWE416_BUFSIZER1);
    buf2R1 = (char *)malloc(CWE416_BUFSIZER1);
    free(buf2R1);
    buf2R2 = (char *)malloc(CWE416_BUFSIZER2);
    buf3R2 = (char *)malloc(CWE416_BUFSIZER2);
    strncpy(buf2R1, input, CWE416_BUFSIZER1 - 1); /* Use after free! */
    free(buf1R1);
    free(buf2R2);
    free(buf3R2);
}

/* --- test2: printf freed pointer --- */
#define CWE416_SIZE 64
static void cwe_416_test2(void) {
    int abrt = 0;
    int err = 1;
    char *ptr = (char *)malloc(CWE416_SIZE * sizeof(char));
    printf("[CWE-416 Test 2] Use After Free: printf on freed pointer\n");
    strcpy(ptr, "This string is in the heap");
    if (err) {
        abrt = 1;
        free(ptr);
        char *ptr2 = (char *)malloc(2 * sizeof(char));
        (void)ptr2;
    }
    if (abrt) {
        printf("  operation aborted before commit. Pointer value is ptr: %s\n", ptr);
    }
}

/* --- test3: use after free in complex control flow --- */
static void cwe416_dangerous_func(int *ptr, int a, int b) {
    int val = 0;
    if (!ptr) return;
    if (a) {
        *ptr += 2;
    } else {
        val = *ptr;
        free(ptr);
    }
    if (b) {
        val += 5;
    } else {
        val += *ptr; /* Use after free! */
    }
    if (a) free(ptr);
    printf("  val = %i\n", val);
}

static void cwe_416_test3(void) {
    printf("[CWE-416 Test 3] Use After Free in dangerous_func\n");
    cwe416_dangerous_func(malloc(sizeof(int)), 0, 0);
}

void run_cwe_416(int test_nr) {
    switch (test_nr) {
        case 1: cwe_416_test1(); break;
        case 2: cwe_416_test2(); break;
        case 3: cwe_416_test3(); break;
        default:
            printf("CWE-416: Tests 1-3 available\n");
            printf("  1: Write to freed heap pointer\n");
            printf("  2: printf on freed pointer\n");
            printf("  3: Use after free in complex control flow\n");
            break;
    }
}
