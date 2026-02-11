/* CWE-369: Divide by Zero */
#include <stdio.h>

static void cwe_369_test1(void) {
    volatile int x;
    volatile int zero = 0;
    printf("[CWE-369 Test 1] Direct division by zero: x = 1/0\n");
    fflush(stdout);
    x = 1 / zero;
    printf("  x = %d\n", x);
}

static void cwe_369_test2(void) {
    volatile int x;
    int a[10];
    a[0] = 0;
    printf("[CWE-369 Test 2] Division by array element: x = 1/a[0]\n");
    x = 1 / a[0];
    printf("  x = %d\n", x);
}

static void cwe_369_test3(void) {
    volatile int x;
    int y = 0;
    printf("[CWE-369 Test 3] Division by zero in if-block: x = 4/y\n");
    if (!y) {
        x = 4 / y;
    }
    printf("  x = %d\n", x);
}

static void cwe_369_test4(void) {
    volatile int x;
    int y = 0;
    printf("[CWE-369 Test 4] Division by zero variable: x = 2/y\n");
    x = 2 / y;
    printf("  x = %d\n", x);
}

void run_cwe_369(int test_nr) {
    switch (test_nr) {
        case 1: cwe_369_test1(); break;
        case 2: cwe_369_test2(); break;
        case 3: cwe_369_test3(); break;
        case 4: cwe_369_test4(); break;
        default:
            printf("CWE-369: Tests 1-4 available\n");
            printf("  1: Direct 1/0\n");
            printf("  2: Via array element\n");
            printf("  3: In if-block\n");
            printf("  4: Via variable\n");
            break;
    }
}
