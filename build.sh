#!/bin/sh
# Usage: SDK=/path/to/ps5-payload-sdk ./build.sh   (made with SDK v0.50)
# Set LLVM_CONFIG if the SDK cannot find your LLVM.
set -e
cd "$(dirname "$0")"
"${SDK:?set SDK to the ps5-payload-sdk folder}/bin/prospero-clang" -Wall -Wextra -Werror -O2 \
  -o aspect43.elf aspect43.c -lkernel_sys -lSceLibcInternal -lSceSystemService
