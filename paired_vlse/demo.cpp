#include "authenticated_results.h"
#include "list_aead.h"
#include <array>
#include <iostream>
#include <openssl/rand.h>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
constexpr size_t D = 3;
constexpr uint64_t epoch = 1;
using vlse::protocol::TokenKeyPair;
#ifdef VLSE_LIST_GCM
using Record = vlse::list::Record<D>;
#else
using Record = vlse::protocol::AeadRecord<D>;
#endif
using Index = vlse::PairedVacuumFilter<43, Record>;
Record Encrypt(const TokenKeyPair &key, const std::array<uint64_t, D> &ids,
               size_t count) {
#ifdef VLSE_LIST_GCM
  return vlse::list::Encrypt<D>(key, epoch, ids, count);
#else
  Record record;
  for (size_t j = 0; j < D; ++j)
    record.components[j] =
        vlse::EncryptLabel(key.key, epoch, key.token, static_cast<uint32_t>(j),
                           j < count, j < count ? ids[j] : 0);
  return record;
#endif
}
} // namespace
int main() {
  try {
    vlse::oprf::NtlOprf oprf{vlse::oprf::SecretKey{}};
    Index index(16);
    const std::array<std::string, 2> keywords{"physics", "biology"};
    const std::array<std::array<uint64_t, D>, 2> documents{
        {{101, 203, 505}, {42, 0, 0}}};
    const std::array<size_t, 2> lengths{3, 1};
    for (size_t i = 0; i < keywords.size(); ++i) {
      const auto key =
          vlse::protocol::DeriveTokenAndKey(oprf.DirectEvaluate(keywords[i]));
      if (!index.Insert(key.token, Encrypt(key, documents[i], lengths[i])))
        throw std::runtime_error("index insertion failed");
    }
    TokenKeyPair pending;
    Record dummy;
    index.FillEmptySlots(
        [&]() {
          vlse::oprf::OprfOutput random{};
          if (RAND_bytes(random.data(), random.size()) != 1)
            throw std::runtime_error("dummy randomness failed");
          pending = vlse::protocol::DeriveTokenAndKey(random);
          dummy = Encrypt(pending, {}, 0);
          return index.FingerprintForToken(pending.token);
        },
        [&]() { return dummy; }, [](uint64_t) { return true; });

    const std::array<std::string, 3> queries{"physics", "biology", "unknown"};
    auto blinds = oprf.PrepareBlindPool(queries.size());
    for (size_t i = 0; i < queries.size(); ++i) {
      const auto key = vlse::protocol::DeriveTokenAndKey(
          oprf.EvaluatePrepared(queries[i], blinds[i]));
      const auto candidates = index.QueryAll(key.token);
      uint64_t attempts = 0;
#ifdef VLSE_LIST_GCM
      const auto result =
          vlse::list::Collect<D, 8>(candidates, key, epoch, attempts);
#else
      const auto result = vlse::benchmark::CollectAuthenticatedResults<D, 8>(
          candidates, key, epoch, attempts);
#endif
      std::cout << queries[i] << ":";
      for (size_t j = 0; j < result.size; ++j)
        std::cout << " " << result.documents[j];
      std::cout << "\n";
      const size_t expected = i < lengths.size() ? lengths[i] : 0;
      if (result.size != expected || attempts != candidates.size() * D)
        throw std::runtime_error("result count or traversal mismatch");
      for (size_t j = 0; j < expected; ++j)
        if (result.documents[j] != documents[i][j])
          throw std::runtime_error("ID mismatch");
    }
    return 0;
  } catch (const std::exception &error) {
    std::cerr << error.what() << "\n";
    return 1;
  }
}
