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

#include "vulns.h"

/* ---- CWE registry ---- */
typedef struct {
    int cwe;
    const char *name;
    int num_tests;
    void (*run)(int test_nr);
} cwe_entry_t;

static cwe_entry_t cwe_table[] = {
    {  20, "Improper Input Validation",                          2, run_cwe_20  },
    { 119, "Buffer Overflow (Bounds)",                           4, run_cwe_119 },
    { 120, "Buffer Copy without Size Check",                     1, run_cwe_120 },
    { 125, "Out-of-bounds Read",                                 4, run_cwe_125 },
    { 134, "Format String",                                      2, run_cwe_134 },
    { 170, "Improper Null Termination",                          1, run_cwe_170 },
    { 190, "Integer Overflow / Wraparound",                      1, run_cwe_190 },
    { 193, "Off-by-one Error",                                   1, run_cwe_193 },
    { 195, "Signed to Unsigned Conversion",                      1, run_cwe_195 },
    { 197, "Numeric Truncation",                                 1, run_cwe_197 },
    { 369, "Divide by Zero",                                     4, run_cwe_369 },
    { 401, "Memory Leak",                                        1, run_cwe_401 },
    { 415, "Double Free",                                        1, run_cwe_415 },
    { 416, "Use After Free",                                     3, run_cwe_416 },
    { 457, "Uninitialized Variable",                             1, run_cwe_457 },
    { 476, "NULL Pointer Dereference",                           1, run_cwe_476 },
    { 665, "Improper Initialization",                            1, run_cwe_665 },
};

#define NUM_CWES (sizeof(cwe_table) / sizeof(cwe_table[0]))

static const char *signame(int sig) {
    switch (sig) {
        case SIGSEGV: return "SIGSEGV (Segmentation Fault)";
        case SIGFPE:  return "SIGFPE (Floating Point Exception / Div-by-Zero)";
        case SIGABRT: return "SIGABRT (Abort)";
        case SIGBUS:  return "SIGBUS (Bus Error)";
        case SIGILL:  return "SIGILL (Illegal Instruction)";
        default:      return "Unknown Signal";
    }
}

static void print_usage2(void) {
    printf("Usage: ./seeve <cwe-number> [test-number]\n");
    printf("       ./seeve list              -- show all available CWEs\n");
    printf("       ./seeve 119               -- run test 1 of CWE-119\n");
    printf("       ./seeve 119 3             -- run test 3 of CWE-119\n");
}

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

int main(int argc, char **argv) {
   // Expect exactly one argument: a file containing the CWE number
    if (argc != 2) {
        print_usage();
        return 1;
    }

    const char *file_path = argv[1];

    int cwe_nr = 0;
    int test_nr = 1; // default test number; adjust if you later want to read it from file as well

    if (read_first_int_from_file(file_path, &cwe_nr) != 0) {
        // Error already printed by helper
        return 1;
    }

    cwe_entry_t *entry = find_cwe(cwe_nr);
    if (!entry) {
        fprintf(stderr, "Unknown CWE number: %d\n", cwe_nr);
        fprintf(stderr, "Use './seeve list' for available CWEs.\n");
        return 1;
    }

    if (test_nr < 1 || test_nr > entry->num_tests) {
        fprintf(stderr, "CWE-%d has tests 1-%d. Test %d does not exist.\n",
                cwe_nr, entry->num_tests, test_nr);
        entry->run(0); /* prints available tests */
        return 1;
    }

    printf("=== CWE-%d: %s (Test %d/%d) ===\n\n",
           cwe_nr, entry->name, test_nr, entry->num_tests);

    /* fork() isolation: child runs the vuln, parent catches crashes */
    fflush(stdout);
    pid_t pid = fork();

    if (pid < 0) {
        perror("fork");
        return 1;
    }

    if (pid == 0) {
        /* Child: run the vulnerability */
        entry->run(test_nr);
        fflush(stdout);
        _exit(0);
    }

    /* Parent: wait for child */
    int status;
    waitpid(pid, &status, 0);

    printf("\n--- Result ---\n");
    if (WIFEXITED(status)) {
        int code = WEXITSTATUS(status);
        if (code == 0) {
            printf("Process exited normally (exit code 0)\n");
        } else {
            printf("Process exited with exit code %d\n", code);
        }
    } else if (WIFSIGNALED(status)) {
        int sig = WTERMSIG(status);
        printf("Process crashed with signal %d (%s)\n", sig, signame(sig));
    }

    return 0;
}
