# seeve - Unified Vulnerability Demo

Single binary that triggers 30 common C vulnerabilities (17 CWEs) on demand, with fork()-based crash isolation.

## Build

```
make
```

Compiles with `-fno-stack-protector -z execstack -no-pie -w` to disable protections.

## Usage

```
./seeve list              # show all available CWEs
./seeve <cwe> [test-nr]   # run a specific vulnerability
./seeve 369               # divide by zero → SIGFPE
./seeve 476               # null pointer deref → SIGSEGV
./seeve 415               # double free → SIGABRT
./seeve 125 2             # out-of-bounds read test 2
```

## CWEs

| CWE | Name | Tests |
|-----|------|-------|
| 20 | Improper Input Validation | 2 |
| 119 | Buffer Overflow (Bounds) | 4 |
| 120 | Buffer Copy without Size Check | 1 |
| 125 | Out-of-bounds Read | 4 |
| 134 | Format String | 2 |
| 170 | Improper Null Termination | 1 |
| 190 | Integer Overflow | 1 |
| 193 | Off-by-one Error | 1 |
| 195 | Signed/Unsigned Conversion | 1 |
| 197 | Numeric Truncation | 1 |
| 369 | Divide by Zero | 4 |
| 401 | Memory Leak | 1 |
| 415 | Double Free | 1 |
| 416 | Use After Free | 3 |
| 457 | Uninitialized Variable | 1 |
| 476 | NULL Pointer Dereference | 1 |
| 665 | Improper Initialization | 1 |

Some tests require stdin input — the program will prompt you.

Based on [conikeec/seeve](https://github.com/conikeec/seeve).
