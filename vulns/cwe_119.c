/* CWE-119: Improper Restriction of Operations within the Bounds of a Memory Buffer */
#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <stdlib.h>

#define CWE119_MAX_SIZE 16

/* --- test1: size_t truncation to unsigned int on 64-bit --- */
static void *cwe119_mymalloc(unsigned int size) { return malloc(size); }

static void cwe_119_test1(void) {
    char *buf;
    printf("[CWE-119 Test 1] size_t truncation vulnerability\n");
    /* On 64-bit: size_t is 8 bytes, unsigned int is 4 bytes.
       0x100000010 truncates to 0x10 (16) in mymalloc, but we write 0x100000010 bytes */
    size_t len = 0x100000010UL;
    printf("  len (size_t) = %zu, truncated to unsigned int = %u\n", len, (unsigned int)len);
    buf = cwe119_mymalloc(len);
    printf("  malloc allocated only %u bytes, but len requests %zu bytes\n",
           (unsigned int)len, len);
    /* Writing beyond the allocated 16 bytes triggers heap overflow */
    memset(buf, 'A', 256);
    printf("  Wrote 256 bytes into a %u-byte buffer\n", (unsigned int)len);
}

/* --- test2: ampersand encoding overflow (heap) --- */
static char *cwe119_copy_input(char *user_supplied_string) {
    int i, dst_index;
    char *dst_buf = (char *)malloc(4 * sizeof(char) * CWE119_MAX_SIZE);
    if (CWE119_MAX_SIZE <= strlen(user_supplied_string)) {
        printf("user string too long, die evil hacker!");
        exit(0);
    }
    dst_index = 0;
    for (i = 0; i < strlen(user_supplied_string); i++) {
        if ('&' == user_supplied_string[i]) {
            dst_buf[dst_index++] = '&';
            dst_buf[dst_index++] = 'a';
            dst_buf[dst_index++] = 'm';
            dst_buf[dst_index++] = 'p';
            dst_buf[dst_index++] = ';';
        } else if ('<' == user_supplied_string[i]) {
            /* encode to &lt; */
        } else {
            dst_buf[dst_index++] = user_supplied_string[i];
        }
    }
    return dst_buf;
}

static void cwe_119_test2(void) {
    char *dst_buff;
    /* 15 ampersands: passes length check (<16), but expands to 75 bytes (15*5) > 64 (4*16) */
    char uss[] = "&&&&&&&&&&&&&&&";
    printf("[CWE-119 Test 2] Ampersand encoding heap overflow\n");
    printf("  Input: 15 '&' chars (passes <16 check, expands to 75 bytes > 64 byte buffer)\n");
    dst_buff = cwe119_copy_input(uss);
    printf("  %s\n", dst_buff);
}

/* --- test3: negative array index --- */
static int cwe119_GetUntrustedOffset(void) {
    int x = -1;
    return x;
}

static void cwe_119_test3(void) {
    char *items[] = {"boat", "car", "truck", "train"};
    int index = cwe119_GetUntrustedOffset();
    printf("[CWE-119 Test 3] Negative array index access\n");
    printf("You selected %s\n", items[index - 1]);
}

/* --- test4: ampersand encoding overflow (stack), hardcoded input --- */
static void cwe_119_test4(void) {
    int i, j = 0;
    char a[CWE119_MAX_SIZE];
    char *input = "&&&&&&&&&&&&&&&"; /* 15 ampersands: passes check, expands to 75 bytes > 16 */

    printf("[CWE-119 Test 4] Ampersand encoding stack overflow (hardcoded input)\n");

    if (CWE119_MAX_SIZE <= strlen(input)) {
        printf("user string too long\n");
        return;
    }

    for (i = 0; i < strlen(input); i++) {
        if ('&' == input[i]) {
            a[j++] = '&';
            a[j++] = 'a';
            a[j++] = 'm';
            a[j++] = 'p';
            a[j++] = ';';
        } else {
            a[j++] = input[i];
        }
    }
    printf("The encoded string is %s\n", a);
}

void run_cwe_119(int test_nr) {
    switch (test_nr) {
        case 1: cwe_119_test1(); break;
        case 2: cwe_119_test2(); break;
        case 3: cwe_119_test3(); break;
        case 4: cwe_119_test4(); break;
        default:
            printf("CWE-119: Tests 1-4 available\n");
            printf("  1: size_t truncation\n");
            printf("  2: Ampersand encoding heap overflow\n");
            printf("  3: Negative array index\n");
            printf("  4: Ampersand encoding stack overflow\n");
            break;
    }
}
