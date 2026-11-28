#pragma once
#include "protocol_derivation.h"
#include "protocol_record.h"
#include <algorithm>
#include <openssl/rand.h>
#include <vector>
namespace vlse::list {
template <size_t D, size_t Max> struct Results {
  std::array<uint64_t, D * Max> documents{};
  size_t size = 0;
};
template <size_t D> struct Record {
  std::array<uint8_t, 12> nonce{};
  std::array<uint8_t, 16 * D> ciphertext{};
  std::array<uint8_t, 16> tag{};
};
inline std::array<uint8_t, 56> Aad(const protocol::TokenKeyPair &k,
                                   uint64_t epoch, uint32_t d,
                                   uint32_t format = 1) {
  std::array<uint8_t, 56> a{};
  const char domain[] = "VLSE-list-GCM-v1";
  std::memcpy(a.data(), domain, 15);
  detail::StoreLittleEndian64(epoch, a.data() + 16);
  for (size_t i = 0; i < 16; ++i)
    a[24 + i] = uint8_t(k.token >> (8 * i));
  detail::StoreLittleEndian32(d, a.data() + 40);
  detail::StoreLittleEndian32(format, a.data() + 44);
  detail::StoreLittleEndian64(uint64_t(d) * 16, a.data() + 48);
  return a;
}
// Static records: a fresh OPRF key per Setup, one encryption per derived key.
// Each record receives a random 96-bit nonce. Layout retries reuse the
// existing encrypted records.
template <size_t D>
Record<D> Encrypt(const protocol::TokenKeyPair &k, uint64_t epoch,
                  const std::array<uint64_t, D> &ids, size_t count) {
  static_assert(sizeof(Record<D>) == 16 * D + 28);
  if (count > D)
    throw std::invalid_argument("list capacity");
  Record<D> out;
  if (RAND_bytes(out.nonce.data(), 12) != 1)
    throw std::runtime_error("nonce generation");
  std::array<uint8_t, 16 * D> plain{};
  for (size_t j = 0; j < D; ++j) {
    plain[16 * j] = 1;
    plain[16 * j + 1] = j < count;
    detail::StoreLittleEndian64(j < count ? ids[j] : 0,
                                plain.data() + 16 * j + 8);
  }
  auto aad = Aad(k, epoch, D);
  detail::EvpCipherContext ctx;
  int n = 0, f = 0;
  if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) !=
          1 ||
      EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, k.key.data(),
                         out.nonce.data()) != 1 ||
      EVP_EncryptUpdate(ctx.get(), nullptr, &n, aad.data(), aad.size()) != 1 ||
      EVP_EncryptUpdate(ctx.get(), out.ciphertext.data(), &n, plain.data(),
                        plain.size()) != 1 ||
      n != int(plain.size()) ||
      EVP_EncryptFinal_ex(ctx.get(), out.ciphertext.data() + n, &f) != 1 ||
      f != 0 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16,
                          out.tag.data()) != 1)
    throw std::runtime_error("list encryption");
  return out;
}
template <size_t D>
bool Decrypt(const Record<D> &in, const protocol::TokenKeyPair &k,
             uint64_t epoch, std::array<uint64_t, D> &ids, size_t &count,
             uint32_t declared_d = D, uint32_t format = 1) {
  count = 0;
  ids.fill(0);
  std::array<uint8_t, 16 * D> plain{};
  auto aad = Aad(k, epoch, declared_d, format);
  detail::EvpCipherContext ctx;
  int n = 0, f = 0;
  if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, nullptr,
                         nullptr) != 1 ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) !=
          1 ||
      EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, k.key.data(),
                         in.nonce.data()) != 1 ||
      EVP_DecryptUpdate(ctx.get(), nullptr, &n, aad.data(), aad.size()) != 1 ||
      EVP_DecryptUpdate(ctx.get(), plain.data(), &n, in.ciphertext.data(),
                        in.ciphertext.size()) != 1 ||
      n != int(plain.size()) ||
      EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16,
                          const_cast<uint8_t *>(in.tag.data())) != 1 ||
      EVP_DecryptFinal_ex(ctx.get(), plain.data() + n, &f) != 1 || f != 0)
    return false;
  // Parse only after whole-list authentication. Validate the entire format
  // before exposing any decoded identifiers.
  for (size_t j = 0; j < D; ++j) {
    if (plain[j * 16] != 1 || plain[j * 16 + 1] > 1)
      return false;
    for (size_t b = 2; b < 8; ++b)
      if (plain[j * 16 + b])
        return false;
  }
  for (size_t j = 0; j < D; ++j)
    if (plain[j * 16 + 1])
      ids[count++] = detail::LoadLittleEndian64(plain.data() + j * 16 + 8);
  return true;
}
template <size_t D>
bool DecryptSerialized(const uint8_t *bytes, size_t length,
                       const protocol::TokenKeyPair &k, uint64_t epoch,
                       std::array<uint64_t, D> &ids, size_t &count) {
  ids.fill(0);
  count = 0;
  if (length != 16 * D + 28 || bytes == nullptr)
    return false;
  Record<D> record;
  std::memcpy(&record, bytes, sizeof(record));
  return Decrypt(record, k, epoch, ids, count);
}
template <size_t D, size_t Max>
Results<D, Max> Collect(const std::vector<Record<D>> &candidates,
                        const protocol::TokenKeyPair &k, uint64_t epoch,
                        uint64_t &components) {
  if (candidates.size() > Max)
    throw std::runtime_error("candidate capacity");
  Results<D, Max> out;
  for (const auto &record : candidates) {
    components += D; // Input component-equivalents; GCM calls=candidate count.
    std::array<uint64_t, D> ids{};
    size_t count = 0;
    if (Decrypt(record, k, epoch, ids, count))
      for (size_t i = 0; i < count; ++i)
        out.documents[out.size++] = ids[i];
  }
  auto end = out.documents.begin() + out.size;
  std::sort(out.documents.begin(), end);
  out.size = std::unique(out.documents.begin(), end) - out.documents.begin();
  return out;
}
} // namespace vlse::list
