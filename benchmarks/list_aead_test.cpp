#include "list_aead.h"
#include <iostream>
#include <map>
void Check(bool ok) {
  if (!ok)
    throw std::runtime_error("list regression failed");
}
template <size_t D> void Run() {
  vlse::protocol::TokenKeyPair key{};
  key.key.fill(7);
  key.token = 123;
  std::array<uint64_t, D> ids{}, out{};
  for (size_t i = 0; i < D; ++i)
    ids[i] = i + 1;
  for (size_t valid = 0; valid <= D; ++valid) {
    auto record = vlse::list::Encrypt<D>(key, 7, ids, valid);
    size_t count = 0;
    Check(vlse::list::Decrypt(record, key, 7, out, count));
    Check(count == valid);
    Check(!vlse::list::DecryptSerialized<D>(
        reinterpret_cast<const uint8_t *>(&record), sizeof(record) - 1, key, 7,
        out, count));
    Check(count == 0);
    Check(!vlse::list::DecryptSerialized<D>(
        reinterpret_cast<const uint8_t *>(&record), sizeof(record) + 1, key, 7,
        out, count));
    Check(count == 0);
    Check(vlse::list::DecryptSerialized<D>(
        reinterpret_cast<const uint8_t *>(&record), sizeof(record), key, 7, out,
        count));
    for (size_t i = 0; i < valid; ++i)
      Check(out[i] == ids[i]);
    auto reject = [&](auto bad, auto k, uint64_t epoch, uint32_t d = D,
                      uint32_t fmt = 1) {
      count = 99;
      out.fill(99);
      Check(!vlse::list::Decrypt(bad, k, epoch, out, count, d, fmt));
      Check(count == 0);
      for (auto v : out)
        Check(v == 0);
    };
    auto bad = record;
    bad.tag[0] ^= 1;
    reject(bad, key, 7);
    bad = record;
    bad.nonce[0] ^= 1;
    reject(bad, key, 7);
    for (size_t j = 0; j < D; ++j) {
      bad = record;
      bad.ciphertext[j * 16] ^= 1;
      reject(bad, key, 7);
    }
    reject(record, key, 8);
    reject(record, key, 7, D + 1);
    reject(record, key, 7, D, 2);
    auto wrong = key;
    wrong.token++;
    reject(record, wrong, 7);
    wrong = key;
    wrong.key[0] ^= 1;
    reject(record, wrong, 7);
    if (D > 1) {
      bad = record;
      for (size_t i = 0; i < 16; ++i)
        std::swap(bad.ciphertext[i], bad.ciphertext[16 + i]);
      reject(bad, key, 7);
    }
    uint64_t attempts = 0;
    std::vector<vlse::list::Record<D>> candidates{record, bad, record};
    auto result = vlse::list::Collect<D, 8>(candidates, key, 7, attempts);
    Check(attempts == 3 * D);
    Check(result.size == valid);
  }
  std::cout << "PASS d=" << D
            << " all padding lengths, tamper, context, duplicate and full "
               "traversal\n";
}
template <size_t D> void Collision() {
  using R = vlse::list::Record<D>;
  vlse::PairedVacuumFilter<5, R> index(256);
  std::vector<vlse::protocol::TokenKeyPair> keys;
  std::vector<R> records;
  for (size_t i = 0; i < 256; ++i) {
    vlse::protocol::TokenKeyPair k{};
    k.token =
        (vlse::Token128(i + 1) << 64) | uint64_t(i * 0x9e3779b97f4a7c15ULL + 7);
    for (size_t b = 0; b < 16; ++b)
      k.key[b] = uint8_t(i + b * 17);
    std::array<uint64_t, D> ids{};
    for (size_t j = 0; j < D; ++j)
      ids[j] = i * D + j + 1;
    auto record = vlse::list::Encrypt<D>(k, 9, ids, D);
    Check(index.Insert(k.token, record));
    keys.push_back(k);
    records.push_back(record);
  }
  bool collision = false;
  for (size_t i = 0; i < keys.size(); ++i) {
    auto candidates = index.QueryAll(keys[i].token);
    collision |= candidates.size() > 1;
    uint64_t attempts = 0;
    auto out = vlse::list::Collect<D, 8>(candidates, keys[i], 9, attempts);
    Check(out.size == D && attempts == candidates.size() * D);
    for (size_t j = 0; j < D; ++j)
      Check(out.documents[j] == i * D + j + 1);
  }
  Check(collision);
  vlse::protocol::TokenKeyPair absent{};
  absent.token = 99999;
  absent.key.fill(241);
  uint64_t attempts = 0;
  Check(vlse::list::Collect<D, 8>(index.QueryAll(absent.token), absent, 9,
                                  attempts)
            .size == 0);
  // Rebuild layouts with the exact saved ciphertexts; no new encryption.
  vlse::PairedVacuumFilter<5, R> retry(512);
  for (size_t i = 0; i < keys.size(); ++i)
    Check(retry.Insert(keys[i].token, records[i]));
  for (size_t i = 0; i < keys.size(); ++i) {
    attempts = 0;
    Check(vlse::list::Collect<D, 8>(retry.QueryAll(keys[i].token), keys[i], 9,
                                    attempts)
              .size == D);
  }
  std::cout << "PASS collision/nonmember/ciphertext reuse d=" << D
            << " (5-bit test fingerprints only)\n";
}
template <size_t D> void FailureRecovery() {
  using R = vlse::list::Record<D>;
  using Index = vlse::PairedVacuumFilter<5, R>;
  Index index(256, .95, 0, 7, 9);
  std::map<std::pair<size_t, uint64_t>, std::vector<vlse::Token128>> groups;
  std::vector<vlse::Token128> tokens;
  for (uint64_t i = 1; i <= 200000 && tokens.empty(); ++i) {
    const auto token = vlse::Token128(i);
    const auto signature = std::make_pair(
        size_t(vlse::detail::HashToken128(token, 7) % index.bucket_count()),
        index.FingerprintForToken(token));
    auto &group = groups[signature];
    group.push_back(token);
    if (group.size() == 9)
      tokens = group;
  }
  Check(tokens.size() == 9);
  std::vector<vlse::protocol::TokenKeyPair> keys;
  std::vector<R> records;
  size_t accepted = 0;
  bool failed = false;
  for (size_t i = 0; i < tokens.size(); ++i) {
    vlse::protocol::TokenKeyPair key{};
    key.token = tokens[i];
    key.key.fill(19);
    key.key[0] = uint8_t(i + 1);
    std::array<uint64_t, D> ids{};
    for (size_t j = 0; j < D; ++j)
      ids[j] = i * D + j + 1;
    keys.push_back(key);
    records.push_back(vlse::list::Encrypt<D>(key, 77, ids, D));
    if (!failed) {
      if (index.Insert(key.token, records.back()))
        ++accepted;
      else
        failed = true;
    }
  }
  Check(failed && accepted > 0 && index.statistics().failed_inserts > 0 &&
        index.statistics().rollback_count > 0);
  for (size_t i = 0; i < accepted; ++i) {
    uint64_t attempts = 0;
    const auto candidates = index.QueryAll(keys[i].token);
    auto result = vlse::list::Collect<D, 8>(candidates, keys[i], 77, attempts);
    Check(result.size == D);
    for (size_t j = 0; j < D; ++j)
      Check(result.documents[j] == i * D + j + 1);
  }
  Index rebuilt(4096, .95, 500, 8, 10);
  for (size_t i = 0; i < records.size(); ++i)
    Check(rebuilt.Insert(keys[i].token, records[i]));
  for (size_t i = 0; i < records.size(); ++i) {
    uint64_t attempts = 0;
    const auto candidates = rebuilt.QueryAll(keys[i].token);
    auto result = vlse::list::Collect<D, 8>(candidates, keys[i], 77, attempts);
    Check(result.size == D);
    bool unchanged = false;
    for (const auto &c : candidates)
      unchanged |= c.nonce == records[i].nonce &&
                   c.ciphertext == records[i].ciphertext &&
                   c.tag == records[i].tag;
    Check(unchanged);
  }
  vlse::protocol::TokenKeyPair absent{};
  absent.token = 999999;
  absent.key.fill(241);
  auto fp = rebuilt.FingerprintForToken(absent.token);
  Check(rebuilt.FillEmptySlots([&]() { return fp; }, []() { return R{}; },
                               [](uint64_t) { return true; }) > 0);
  uint64_t dummy_attempts = 0;
  auto dummy_candidates = rebuilt.QueryAll(absent.token);
  Check(!dummy_candidates.empty());
  Check(vlse::list::Collect<D, 8>(dummy_candidates, absent, 77, dummy_attempts)
            .size == 0);
  Check(dummy_attempts == dummy_candidates.size() * D);
  std::cout << "PASS forced Insert failure + rollback + enlarged rebuild d="
            << D << " preserved=" << accepted << " recovered=" << records.size()
            << "\n";
}
template <size_t D> void All() {
  Run<D>();
  Collision<D>();
  FailureRecovery<D>();
}
int main() {
  try {
    All<1>();
    All<5>();
    All<10>();
    All<15>();
    All<20>();
    All<22>();
    All<23>();
    All<24>();
    All<32>();
  } catch (const std::exception &e) {
    std::cerr << e.what() << '\n';
    return 1;
  }
}
