#!/usr/bin/env bash
set -euo pipefail
repo_dir="$(cd "$(dirname "$0")/.." && pwd)"
build_dir="${VLSE_BUILD_DIR:-${repo_dir}/build-release}"
cmake -S "${repo_dir}" -B "${build_dir}" -DCMAKE_BUILD_TYPE=Release
cmake --build "${build_dir}" -j 4
ctest --test-dir "${build_dir}" --output-on-failure
for executable in vlse_protocol_benchmark vlse_list_benchmark; do
    "${build_dir}/benchmarks/${executable}" --keywords 256 --queries 8 --dmax 20 --seed 7
done
