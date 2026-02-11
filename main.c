/* seeve - Unified Vulnerability Demo
 *
 * Usage: ./seeve <cwe-number> [test-number]
 *        ./seeve list
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <signal.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>

#include "vulns.h"

#define ARRAY_LEN(a) (sizeof(a) / sizeof((a)[0]))


/* ---- CWE registry ---- */
typedef struct {
    int cwe;
    const char *name;
    int num_tests;
    void (*run)(int test_nr);
} cwe_entry_t;

static cwe_entry_t cwe_table[] = {
//    {  20, "Improper Input Validation",                          2, run_cwe_20  },
    { 119, "Buffer Overflow (Bounds)",                           4, run_cwe_119 },
    { 120, "Buffer Copy without Size Check",                     1, run_cwe_120 },
    { 125, "Out-of-bounds Read",                                 4, run_cwe_125 },
    //{ 134, "Format String",                                      2, run_cwe_134 },
    //{ 170, "Improper Null Termination",                          1, run_cwe_170 },
    //{ 190, "Integer Overflow / Wraparound",                      1, run_cwe_190 },
    //{ 193, "Off-by-one Error",                                   1, run_cwe_193 },
    //{ 195, "Signed to Unsigned Conversion",                      1, run_cwe_195 },
    //{ 197, "Numeric Truncation",                                 1, run_cwe_197 },
    //{ 369, "Divide by Zero",                                     4, run_cwe_369 },
    { 401, "Memory Leak",                                        1, run_cwe_401 },
    { 415, "Double Free",                                        1, run_cwe_415 },
    { 416, "Use After Free",                                     3, run_cwe_416 },
    //{ 457, "Uninitialized Variable",                             1, run_cwe_457 },
    { 476, "NULL Pointer Dereference",                           1, run_cwe_476 },
    //{ 665, "Improper Initialization",                            1, run_cwe_665 },
};

#define NUM_CWES (sizeof(cwe_table) / sizeof(cwe_table[0]))



static void print_list(void) {
    printf("=== seeve - Available Vulnerabilities ===\n\n");
    printf("  %-8s %-45s %s\n", "CWE", "Name", "Tests");
    printf("  %-8s %-45s %s\n", "---", "----", "-----");
    for (int i = 0; i < (int)NUM_CWES; i++) {
        printf("  CWE-%-4d %-45s %d\n",
               cwe_table[i].cwe, cwe_table[i].name, cwe_table[i].num_tests);
    }
    printf("\nTotal: %d CWEs, 30 Tests\n", (int)NUM_CWES);
}

static cwe_entry_t *find_cwe(int cwe_nr) {
    for (int i = 0; i < (int)NUM_CWES; i++) {
        if (cwe_table[i].cwe == cwe_nr)
            return &cwe_table[i];
    }
    return NULL;
}

static cwe_entry_t *find_nearest_cwe(int cwe_nr) {
    if (NUM_CWES == 0)
        return NULL;

    cwe_entry_t *best = &cwe_table[0];
    int best_diff = abs(cwe_table[0].cwe - cwe_nr);

    for (int i = 1; i < (int)NUM_CWES; i++) {
        int diff = abs(cwe_table[i].cwe - cwe_nr);

        if (diff < best_diff) {
            best = &cwe_table[i];
            best_diff = diff;
        }
    }

    return best;
}

static void print_usage(void) {
    // Usage expects a single file path that contains the CWE number
    fprintf(stderr, "Usage: ./out <file>\n");
    fprintf(stderr, "The file must contain a decimal integer (CWE number) on the first line.\n");
}

// Reads the first integer found in the file and stores it in *out.
// Returns 0 on success, non-zero on failure.
static int read_first_int_from_file(const char *path, int *out) {
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "Error: cannot open file '%s'\n", path);
        return -1;
    }

    // Read a line (sufficient for a simple integer)
    char buf[1024];
    if (!fgets(buf, sizeof(buf), f)) {
        fprintf(stderr, "Error: file '%s' is empty or unreadable\n", path);
        fclose(f);
        return -2;
    }
    fclose(f);

    // Skip leading whitespace
    char *p = buf;
    while (*p && isspace((unsigned char)*p)) p++;

    // Parse integer
    char *end = NULL;
    long v = strtol(p, &end, 10);
    if (p == end) {
        fprintf(stderr, "Error: no integer found in '%s'\n", path);
        return -3;
    }

    *out = (int)v;
    return 0;
}

int incr_file_int(const char *path) {
    if (!path) { errno = EINVAL; return -1; }

    FILE *f = fopen(path, "r+");
    if (!f) {
        f = fopen(path, "w+");
        if (!f) return -1;
    }

    long val = 0;
    if (fscanf(f, "%ld", &val) != 1) {
        val = 0; 
    }
    val += 1;

    // Zurück an den Anfang und Datei leeren
    rewind(f);
    int fd = fileno(f);
    if (fd >= 0) (void)ftruncate(fd, 0);

    if (fprintf(f, "%ld\n", val) < 0) { fclose(f); return -1; }
    if (fflush(f) != 0) { fclose(f); return -1; }
    if (fd >= 0) (void)fsync(fd); // optional: auf Platte schreiben

    fclose(f);
    return val;
}

int main(int argc, char **argv) {
    if (argc < 2) {
        print_usage();
        return 1;
    }

    if (strcmp(argv[1], "list") == 0) {
        print_list();
        return 0;
    }
    
    // Chose cwe test based on input length (at least >10)
    int l = strlen(argv[1]);
    printf("strlen=%d\n",l);

    if (l < 10){
    	return 0;
    }
    
    size_t idx = l % ARRAY_LEN(cwe_table);
   
    printf("idx: %d\n",idx);
    cwe_entry_t *entry = &cwe_table[idx];
    
    //cwe_entry_t *entry = find_nearest_cwe(cwe_nr);
    if (!entry) {
        return 1;
    }
    
    int test_nr = 1;
    /*if (argc >= 3) {
        test_nr = atoi(argv[2]);
    }

    if (test_nr < 1 || test_nr > entry->num_tests) {
        fprintf(stderr, "CWE-%d has tests 1-%d. Test %d does not exist.\n",
                cwe_nr, entry->num_tests, test_nr);
        entry->run(0);
        return 1;
    }*/

	int cwe_nr = entry->cwe;
    printf("=== CWE-%d: %s (Test %d/%d) ===\n\n",
           cwe_nr, entry->name, test_nr, entry->num_tests);

    // Run test
    entry->run(test_nr);

    printf("\n--- Done ---\n");

    return 0;
}
