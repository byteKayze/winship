#!/usr/bin/env bash
# Builds original PE32/PE32+ fixtures using GNU binutils. No programs are run.
set -euo pipefail
src="$(cd "$(dirname "${BASH_SOURCE[0]}")/fixtures-src" && pwd)"
out="${1:?pass an empty output directory}"
mkdir -p "$out"; cd "$out"
as --64 -o sample-elf.o "$src/sample.s"
objcopy -O pe-x86-64 sample-elf.o sample.o
ld -mi386pep --no-insert-timestamp --dll --entry DllMain --out-implib libsample.a -o sample.dll sample.o "$src/sample.def"
as --64 -o app-elf.o "$src/app.s"
objcopy -O pe-x86-64 app-elf.o app.o
ld -mi386pep --no-insert-timestamp --image-base 0x400000 --entry entry --subsystem console -o app.exe app.o libsample.a
as --32 -o sample32-elf.o "$src/sample32.s"
objcopy -O pe-i386 sample32-elf.o sample32.o
ld -mi386pe --no-insert-timestamp --dll --entry _DllMain -o sample-x86.dll sample32.o "$src/sample.def"
ld -mi386pep --no-insert-timestamp --dll --entry DllMain -o sample-wrong-export.dll sample.o "$src/wrong.def"
ld -mi386pep --no-insert-timestamp --dll --entry DllMain -o sample-forward.dll sample.o "$src/forwarding.def"
ld -mi386pep --no-insert-timestamp --dll --entry DllMain -o other.dll sample.o "$src/other.def"
objdump -p app.exe > app.objdump.txt
objdump -p sample.dll > sample.objdump.txt
grep -q 'DLL Name: sample.dll' app.objdump.txt
grep -q 'value' app.objdump.txt
grep -q 'value' sample.objdump.txt
