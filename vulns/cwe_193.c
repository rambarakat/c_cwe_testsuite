/* CWE-193: Off-by-one Error */
#include <stdio.h>
#include <string.h>

static void cwe_193_test1(void) {
    char firstname[20];
    char lastname[20];
    char fullname[40];
    printf("[CWE-193 Test 1] Off-by-one with strncat\n");
    memset(firstname, 'A', 19);
    firstname[19] = '\0';
    memset(lastname, 'B', 19);
    lastname[19] = '\0';
    fullname[0] = '\0';
    strncat(fullname, firstname, 20);
    strncat(fullname, lastname, 20); /* off-by-one: null terminator at byte 40 */
    printf("  fullname: %s\n", fullname);
}

void run_cwe_193(int test_nr) {
    switch (test_nr) {
        case 1: cwe_193_test1(); break;
        default:
            printf("CWE-193: Test 1 available\n");
            printf("  1: strncat off-by-one\n");
            break;
    }
}
