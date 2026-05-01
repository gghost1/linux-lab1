#!/usr/bin/env python3
"""Backward ldd: find ELF executables that use shared libraries."""

from __future__ import annotations

import argparse
import json
import os
import stat
import struct
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


PT_LOAD = 1
PT_DYNAMIC = 2

DT_NULL = 0
DT_NEEDED = 1
DT_STRTAB = 5
DT_STRSZ = 10
DT_SONAME = 14

ET_EXEC = 2
ET_DYN = 3

MACHINES = {
    3: "x86",
    40: "armv7",
    62: "x86_64",
    183: "aarch64",
}


@dataclass(frozen=True)
class LoadSegment:
    offset: int
    vaddr: int
    filesz: int
    memsz: int


@dataclass(frozen=True)
class ElfInfo:
    arch: str
    needed: tuple[str, ...]
    soname: str | None = None


class ElfError(Exception):
    pass


def unpack_from(fmt: str, data: bytes, offset: int) -> tuple[int, ...]:
    try:
        return struct.unpack_from(fmt, data, offset)
    except struct.error as exc:
        raise ElfError(str(exc)) from exc


def read_c_string(data: bytes, offset: int, limit: int) -> str:
    if offset < 0 or offset >= len(data):
        raise ElfError("string offset is outside the file")
    end_limit = min(len(data), offset + max(limit, 0))
    end = data.find(b"\0", offset, end_limit)
    if end == -1:
        end = end_limit
    return data[offset:end].decode("utf-8", errors="replace")


def vaddr_to_offset(vaddr: int, loads: Iterable[LoadSegment], file_size: int) -> int | None:
    for segment in loads:
        start = segment.vaddr
        end = segment.vaddr + max(segment.filesz, segment.memsz)
        if start <= vaddr < end:
            offset = segment.offset + (vaddr - start)
            if 0 <= offset < file_size:
                return offset
    if 0 <= vaddr < file_size:
        return vaddr
    return None


def parse_elf(path: Path) -> ElfInfo:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ElfError(str(exc)) from exc

    if len(data) < 52 or data[:4] != b"\x7fELF":
        raise ElfError("not an ELF file")

    elf_class = data[4]
    elf_data = data[5]
    if elf_class not in (1, 2) or elf_data not in (1, 2):
        raise ElfError("unsupported ELF class or byte order")

    endian = "<" if elf_data == 1 else ">"
    word64 = elf_class == 2
    e_type, e_machine = unpack_from(endian + "HH", data, 16)
    if e_type not in (ET_EXEC, ET_DYN):
        raise ElfError("not an executable ELF type")

    arch = MACHINES.get(e_machine)
    if arch is None:
        raise ElfError(f"unsupported machine {e_machine}")

    if word64:
        e_phoff = unpack_from(endian + "Q", data, 32)[0]
        e_phentsize, e_phnum = unpack_from(endian + "HH", data, 54)
    else:
        e_phoff = unpack_from(endian + "I", data, 28)[0]
        e_phentsize, e_phnum = unpack_from(endian + "HH", data, 42)

    loads: list[LoadSegment] = []
    dynamic_offset = 0
    dynamic_size = 0

    for index in range(e_phnum):
        offset = e_phoff + index * e_phentsize
        if offset + e_phentsize > len(data):
            raise ElfError("program header is outside the file")
        p_type = unpack_from(endian + "I", data, offset)[0]
        if word64:
            p_offset, p_vaddr, _, p_filesz, p_memsz = unpack_from(endian + "QQQQQ", data, offset + 8)
        else:
            p_offset, p_vaddr, _, p_filesz, p_memsz = unpack_from(endian + "IIIII", data, offset + 4)

        if p_type == PT_LOAD:
            loads.append(LoadSegment(p_offset, p_vaddr, p_filesz, p_memsz))
        elif p_type == PT_DYNAMIC:
            dynamic_offset = p_offset
            dynamic_size = p_filesz

    if not dynamic_offset or not dynamic_size:
        raise ElfError("no dynamic section")
    if dynamic_offset + dynamic_size > len(data):
        raise ElfError("dynamic section is outside the file")

    entry_size = 16 if word64 else 8
    strtab_addr: int | None = None
    strtab_size = 0
    needed_offsets: list[int] = []
    soname_offset: int | None = None

    for offset in range(dynamic_offset, dynamic_offset + dynamic_size, entry_size):
        if offset + entry_size > len(data):
            break
        if word64:
            tag, value = unpack_from(endian + "qQ", data, offset)
        else:
            tag, value = unpack_from(endian + "iI", data, offset)
        if tag == DT_NULL:
            break
        if tag == DT_NEEDED:
            needed_offsets.append(value)
        elif tag == DT_STRTAB:
            strtab_addr = value
        elif tag == DT_STRSZ:
            strtab_size = value
        elif tag == DT_SONAME:
            soname_offset = value

    if strtab_addr is None or (not needed_offsets and soname_offset is None):
        raise ElfError("no dynamic library names")

    strtab_offset = vaddr_to_offset(strtab_addr, loads, len(data))
    if strtab_offset is None:
        raise ElfError("cannot locate dynamic string table")

    needed = tuple(
        read_c_string(data, strtab_offset + needed_offset, strtab_size - needed_offset)
        for needed_offset in needed_offsets
    )
    soname = None
    if soname_offset is not None:
        soname = read_c_string(data, strtab_offset + soname_offset, strtab_size - soname_offset)
    return ElfInfo(arch=arch, needed=needed, soname=soname)


def is_executable_file(path: Path) -> bool:
    try:
        mode = path.stat().st_mode
    except OSError:
        return False
    return stat.S_ISREG(mode) and bool(mode & 0o111)


def build_filters(libraries: list[str]) -> dict[str, set[str]]:
    filters: dict[str, set[str]] = {}
    for library in libraries:
        path = Path(library)
        names = {library}
        arches: set[str] = set()
        if path.exists():
            names.add(path.name)
            try:
                info = parse_elf(path)
            except ElfError:
                pass
            else:
                arches.add(info.arch)
                if info.soname:
                    names.add(info.soname)
        for name in names:
            filters.setdefault(name, set()).update(arches)
    return filters


def scan(scan_dir: Path, filters: dict[str, set[str]]) -> dict[str, dict[str, list[str]]]:
    result: dict[str, dict[str, list[str]]] = {}
    for root, dirs, files in os.walk(scan_dir, topdown=True, followlinks=False):
        dirs[:] = [name for name in dirs if not Path(root, name).is_symlink()]
        for name in files:
            path = Path(root, name)
            if not is_executable_file(path):
                continue
            try:
                info = parse_elf(path)
            except ElfError:
                continue
            for library in info.needed:
                if filters and library not in filters:
                    continue
                if filters.get(library) and info.arch not in filters[library]:
                    continue
                result.setdefault(info.arch, {}).setdefault(library, []).append(str(path))
    for libraries in result.values():
        for paths in libraries.values():
            paths.sort()
    return result


def sorted_report_items(libraries: dict[str, list[str]]) -> list[tuple[str, list[str]]]:
    return sorted(libraries.items(), key=lambda item: (-len(item[1]), item[0]))


def format_text_report(scan_dir: Path, result: dict[str, dict[str, list[str]]]) -> str:
    lines = [f"Report on dynamic used libraries by ELF executables on {scan_dir.resolve()}"]
    if not result:
        lines.append("No matching executable usages found.")
        return "\n".join(lines) + "\n"

    for arch in sorted(result):
        title = f" {arch} "
        lines.append(title.center(32, "-"))
        for library, paths in sorted_report_items(result[arch]):
            lines.append(f"{library} ({len(paths)} execs)")
            lines.extend(f"-> {path}" for path in paths)
    return "\n".join(lines) + "\n"


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="bldd",
        description="Backward ldd: show executable ELF files that use shared libraries.",
        epilog=(
            "Examples:\n"
            "  python3 bldd.py --scan-dir /usr/bin libc.so.6\n"
            "  python3 bldd.py --scan-dir /usr/bin /lib/x86_64-linux-gnu/libc.so.6\n"
            "  python3 bldd.py --scan-dir /bin --output report.txt\n"
            "  python3 bldd.py --scan-dir /usr/bin --format json --output report.json"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("libraries", nargs="*", help="library names or paths, e.g. libc.so.6")
    parser.add_argument("-d", "--scan-dir", default=".", type=Path, help="directory to scan")
    parser.add_argument("-o", "--output", type=Path, help="write report to this file")
    parser.add_argument("-f", "--format", choices=("text", "json"), default="text", help="report format")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    scan_dir = args.scan_dir
    if not scan_dir.is_dir():
        print(f"bldd: scan directory does not exist: {scan_dir}", file=sys.stderr)
        return 2

    result = scan(scan_dir, build_filters(args.libraries))
    if args.format == "json":
        output = json.dumps(result, indent=2, sort_keys=True) + "\n"
    else:
        output = format_text_report(scan_dir, result)

    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(output, encoding="utf-8")
    else:
        print(output, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
