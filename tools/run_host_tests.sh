#!/bin/sh
# Host tests with warnings as errors (audit A6). Run from anywhere;
# the partition test reads partitions.csv from the repo root.
set -eu
cd "$(dirname "$0")/.."
g++ -std=c++17 -O2 -Wall -Wextra -Wpedantic -Werror -I src \
    tests/host_test.cpp -o /tmp/xoads_host_test
/tmp/xoads_host_test
