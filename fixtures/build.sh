#!/bin/sh
# Rebuilds the benign PE fixtures from fixtures/src with mingw-w64.
# The outputs are committed so the evaluation is reproducible without mingw.
# The binaries are for static analysis only: never load, install or run them.
set -eu
cd "$(dirname "$0")"
OUT=bin
mkdir -p "$OUT"

CC64=x86_64-w64-mingw32-gcc
CC32=i686-w64-mingw32-gcc
DDK64="$($CC64 -print-sysroot)/x86_64-w64-mingw32/include/ddk"
DDK32="$($CC32 -print-sysroot)/i686-w64-mingw32/include/ddk"

COMMON="-std=c11 -Wall -Wextra -Werror -fno-ident -fno-stack-protector -ffile-prefix-map=$(pwd)=."
LDDRV="-shared -nostdlib -nostartfiles -s -Wl,--subsystem,native -Wl,--no-insert-timestamp -Wl,--dynamicbase -Wl,--nxcompat -Wl,--file-alignment,0x200 -Wl,--section-alignment,0x1000"

drv64() { # out opt defines...
    out=$1; opt=$2; shift 2
    $CC64 $COMMON $opt -mno-stack-arg-probe -I"$DDK64" "$@" $LDDRV -Wl,--entry,DriverEntry \
        -Wl,--image-base,0x140000000 -o "$OUT/$out" -lntoskrnl -lhal
}

drv64 dg_sample_x64_O2.sys -O2 src/dg_sample.c
drv64 dg_sample_x64_O2_rebuild.sys -O2 src/dg_sample.c
drv64 dg_sample_x64_O0.sys -O0 src/dg_sample.c
drv64 dg_sample_x64_Os.sys -Os src/dg_sample.c
drv64 dg_sample_checksum_x64_O2.sys -O2 src/dg_sample.c -DDG_EXTRA_CHECKSUM
drv64 dg_sample_procnotify_x64_O2.sys -O2 src/dg_sample.c -DDG_EXTRA_PROCNOTIFY
drv64 dg_filter_x64_O2.sys -O2 src/dg_filter.c

$CC32 $COMMON -O2 -I"$DDK32" src/dg_sample.c $LDDRV -Wl,--entry,_DriverEntry@8 \
    -Wl,--image-base,0x10000 -o "$OUT/dg_sample_x86_O2.sys" -lntoskrnl -lhal

$CC64 $COMMON -O2 -s -Wl,--no-insert-timestamp src/dg_hello.c -o "$OUT/dg_hello_x64.exe"

shasum -a 256 "$OUT"/* > SHA256SUMS
$CC64 --version | head -n 1 > TOOLCHAIN
cat SHA256SUMS
