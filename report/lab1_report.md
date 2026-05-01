# Lab 1: ELF backward ldd

## Antipov Dmitrii, repo: https://github.com/gghost1/linux-lab1 (real reports and source code)

## Task

The task is to implement `bldd` (backward `ldd`): an application that scans ELF executables and reports which executables use specified shared libraries.

Required features:

- configurable scan directory;
- output report;
- sorting by number of executable usages, high to low;
- architecture-dependent processing for x86, x86_64, armv7, and aarch64;
- help message with usage examples.

## Implementation

The solution is implemented in Python 3 in `bldd.py`.

The program does not execute scanned files. It reads ELF files directly:

- checks ELF magic, class, byte order, type, and machine;
- supports 32-bit and 64-bit ELF files;
- maps machines to `x86`, `x86_64`, `armv7`, and `aarch64`;
- reads program headers and finds `PT_DYNAMIC`;
- extracts `DT_NEEDED` entries from the dynamic string table;
- accepts library names and library file paths;
- if a library file path is passed, its ELF architecture and `DT_SONAME` are used for architecture-dependent matching.

Usage:

```text
usage: python3 bldd.py [-h] [-d SCAN_DIR] [-o OUTPUT] [-f {text,json}] [libraries ...]
```

Examples:

```text
python3 bldd.py -h
python3 bldd.py --scan-dir /usr/bin libc.so.6
python3 bldd.py --scan-dir /usr/bin /lib/x86_64-linux-gnu/libc.so.6
python3 bldd.py --scan-dir /bin --output report.txt
python3 bldd.py --scan-dir /usr/bin --format json --output report.json
```

## Verification environment

Remote Linux server:

```text
Linux fhm22gmotk8ebudt7bna 5.15.0-176-generic #186-Ubuntu SMP Fri Mar 13 11:01:42 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux
```

Available tools:

```text
python3
readelf
objdump
file
ldd
```

## Validation commands

Remote Linux checks:

```bash
python3 -m py_compile bldd.py
python3 bldd.py -h
python3 bldd.py --scan-dir /usr/bin /lib/x86_64-linux-gnu/libc.so.6 --output report/usrbin_libc.txt
head -n 50 report/usrbin_libc.txt
python3 bldd.py --scan-dir /usr/bin --format json --output report/usrbin_all.json
head -n 50 report/usrbin_all.json
```

## bldd help result

![](./screenshots/help.png)

## bldd scan results

![](./screenshots/libc-report.png)
![](./screenshots/all-report.png)

In the reports `/usr/bin/ls` found:

![](./screenshots/ls-in-txt.png)
![](./screenshots/ls-in-json.png)

## readelf and ldd cross-check

```bash
readelf -d /usr/bin/ls
ldd /usr/bin/ls
```

![](./screenshots/cross-check.png)

`readelf` and `ldd` both show that `/usr/bin/ls` uses `libc.so.6`, matching the `bldd` result.
