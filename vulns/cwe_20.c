/* CWE-20: Improper Input Validation */
#include <stdio.h>
#include <stdlib.h>

#define CWE20_MAX_DIM 100

struct cwe20_board_square_t {
    int height;
    int width;
};

/* --- test1: negative values bypass dimension check --- */
static void cwe_20_test1(void) {
    int m, n;
    struct cwe20_board_square_t *board;
    printf("[CWE-20 Test 1] Improper Input Validation (negative dimensions)\n");
    /* Hardcoded negative values bypass the > MAX_DIM check */
    m = -100;
    n = -100;
    printf("  Board height: %d, width: %d\n", m, n);
    if (m > CWE20_MAX_DIM || n > CWE20_MAX_DIM) {
        printf("Value too large: Die evil hacker!\n");
        return;
    }
    printf("  Allocating %d * %d * %lu bytes...\n", m, n, sizeof(struct cwe20_board_square_t));
    board = (struct cwe20_board_square_t *)malloc(m * n * sizeof(struct cwe20_board_square_t));
    printf("  board = %p\n", (void *)board);
}

/* --- test2: partial sscanf leaves n uninitialized --- */
static void cwe20_parse_data(char *untrusted_input) {
    int m, n, error;
    error = sscanf(untrusted_input, "%d:%d", &m, &n);
    if (EOF == error) {
        printf("Did not specify integer value. Die evil hacker!\n");
    }
    printf("  m is %d and n is %d\n", m, n);
}

static void cwe_20_test2(void) {
    printf("[CWE-20 Test 2] Partial sscanf -> uninitialized variable\n");
    printf("  Input: \"123:\" (n remains uninitialized)\n");
    cwe20_parse_data("123:");
}

void run_cwe_20(int test_nr) {
    switch (test_nr) {
        case 1: cwe_20_test1(); break;
        case 2: cwe_20_test2(); break;
        default:
            printf("CWE-20: Tests 1-2 available\n");
            printf("  1: Negative dimensions in malloc\n");
            printf("  2: Partial sscanf -> uninitialized variable\n");
            break;
    }
}
