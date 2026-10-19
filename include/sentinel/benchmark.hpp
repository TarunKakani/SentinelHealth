// Hybrid (X25519+ML-KEM-768, Ed25519+ML-DSA-65) vs classical-only
// (X25519, Ed25519) latency and size comparison for the benchmark page.
#pragma once

#include <string>
#include <vector>

namespace sentinel {

struct BenchRow {
  std::string operation;
  double classical_us;  // mean microseconds per operation
  double hybrid_us;
};

struct SizeRow {
  std::string item;
  std::size_t classical_bytes;
  std::size_t hybrid_bytes;
};

struct BenchmarkResult {
  int iterations;
  std::size_t record_bytes;
  std::vector<BenchRow> timings;
  std::vector<SizeRow> sizes;
};

BenchmarkResult run_benchmark(int iterations, std::size_t record_bytes = 1024);

}  // namespace sentinel
