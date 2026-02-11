/* CWE-125: Out-of-bounds Read */
#include <stdio.h>

static void cwe_125_test1(void) {
    int a[10];
    printf("[CWE-125 Test 1] Out-of-bounds write: a[10] = 0\n");
    a[10] = 0;
}

static void cwe_125_test2(void) {
    int x;
    int y = 10;
    int a[10];
    printf("[CWE-125 Test 2] Out-of-bounds read: a[10]\n");
    x = a[y];
    printf("  Read: %d\n", x);
}

static void cwe_125_test3(void) {
    int x;
    int y = 10;
    int a[10];
    printf("[CWE-125 Test 3] Out-of-bounds read: a[y+2] = a[12]\n");
    if (y) {
        x = a[y + 2];
    }
    printf("  Read: %d\n", x);
}

static void cwe_125_test4(void) {
    int y = 10;
    int a[10];
    printf("[CWE-125 Test 4] Loop boundary off-by-one: a[10]=10\n");
    while (y >= 0) {
        a[y] = y;
        y = y - 1;
    }
}

void run_cwe_125(int test_nr) {
    switch (test_nr) {
        case 1: cwe_125_test1(); break;
        case 2: cwe_125_test2(); break;
        case 3: cwe_125_test3(); break;
        case 4: cwe_125_test4(); break;
        default:
            printf("CWE-125: Tests 1-4 available\n");
            printf("  1: Out-of-bounds write a[10]\n");
            printf("  2: Out-of-bounds read a[10]\n");
            printf("  3: Out-of-bounds read a[y+2]\n");
            printf("  4: Loop off-by-one\n");
            break;
    }
}
