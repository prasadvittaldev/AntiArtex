#!/usr/bin/env bash
# Build antiartex-core (frozen, patched core engine) from this in-repo tree.
#
#   bash antiartex-core/build.sh
#
# No network: the source is vendored here (see the repository NOTICE). Compiles the C
# daemon, runs the engine's own tests, then assembles the runtime bundle in
# ./build (gitignored): tinybotd + the model and path table. Point
# ANTIARTEX_CORE at ./build, or let it default to it.
#
# Needs make and a C compiler. Apache-2.0 (see LICENSE).
set -euo pipefail
cd "$(dirname "$0")"

echo "[1/3] Compiling libtinybot + tinybotd (c/)…"
make -s -C c

if [ -n "${ANTIARTEX_SKIP_TESTS:-}" ]; then
    echo "[2/3] Skipping engine tests (ANTIARTEX_SKIP_TESTS set)."
else
    echo "[2/3] Running engine tests…"
    for t in golden_public_v1 test_hashed_table test_action_log test_rescore; do
        if python3 "stream/$t.py" >"stream/$t.out" 2>&1; then
            echo "      ok: $t"
        else
            cat "stream/$t.out"; echo "FAILED: $t"; exit 1
        fi
        rm -f "stream/$t.out"
    done
fi

echo "[3/3] Assembling runtime bundle in ./build …"
mkdir -p build
cp c/build/tinybotd model/core-v1-k5.txt model/path-table-v2.tsv LICENSE build/
echo "built: $PWD/build"
echo "set ANTIARTEX_CORE=$PWD/build (or let it default to this path)"
