#include "fidolizer/crypto.hpp"

#import <Foundation/Foundation.h>
#import <Security/Security.h>

#include <cstring>
#include <stdexcept>

namespace fidolizer {
namespace {

[[noreturn]] void enclaveFail(const char* what) { throw std::runtime_error(what); }

id loadKey(std::span<const std::uint8_t> blob) {
  NSDictionary* attributes = @{
    (id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom,
    (id)kSecAttrKeyClass : (id)kSecAttrKeyClassPrivate,
    (id)kSecAttrTokenID : (id)kSecAttrTokenIDSecureEnclave,
    @"toid" : [NSData dataWithBytes:blob.data() length:blob.size()],
  };
  id key = CFBridgingRelease(
      SecKeyCreateWithData((__bridge CFDataRef)[NSData data], (__bridge CFDictionaryRef)attributes, nullptr));
  if (key == nil) enclaveFail("secure enclave key");
  return key;
}

P256Public publicOf(id key) {
  id pub = CFBridgingRelease(SecKeyCopyPublicKey((__bridge SecKeyRef)key));
  NSData* raw = pub ? CFBridgingRelease(SecKeyCopyExternalRepresentation((__bridge SecKeyRef)pub, nullptr)) : nil;
  if (raw.length != 65) enclaveFail("secure enclave public key");
  const auto* bytes = static_cast<const std::uint8_t*>(raw.bytes);
  P256Public out;
  std::memcpy(out.x.data(), bytes + 1, kP256Len);
  std::memcpy(out.y.data(), bytes + 1 + kP256Len, kP256Len);
  return out;
}

}  // namespace

EnclaveKey enclaveGenerate() {
  @autoreleasepool {
    id access = CFBridgingRelease(SecAccessControlCreateWithFlags(
        kCFAllocatorDefault, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, kSecAccessControlPrivateKeyUsage, nullptr));
    if (access == nil) enclaveFail("secure enclave access control");
    NSDictionary* attributes = @{
      (id)kSecAttrKeyType : (id)kSecAttrKeyTypeECSECPrimeRandom,
      (id)kSecAttrKeySizeInBits : @256,
      (id)kSecAttrTokenID : (id)kSecAttrTokenIDSecureEnclave,
      (id)kSecPrivateKeyAttrs : @{(id)kSecAttrIsPermanent : @NO, (id)kSecAttrAccessControl : access},
    };
    id key = CFBridgingRelease(SecKeyCreateRandomKey((__bridge CFDictionaryRef)attributes, nullptr));
    if (key == nil) enclaveFail("secure enclave keygen");
    NSDictionary* info = CFBridgingRelease(SecKeyCopyAttributes((__bridge SecKeyRef)key));
    NSData* blob = info[@"toid"];
    if (![blob isKindOfClass:[NSData class]] || blob.length == 0) enclaveFail("secure enclave key blob");
    const auto* bytes = static_cast<const std::uint8_t*>(blob.bytes);
    return {std::vector<std::uint8_t>(bytes, bytes + blob.length), publicOf(key)};
  }
}

P256Public enclavePublic(std::span<const std::uint8_t> blob) {
  @autoreleasepool {
    return publicOf(loadKey(blob));
  }
}

std::vector<std::uint8_t> enclaveSign(std::span<const std::uint8_t> blob, std::span<const std::uint8_t> message) {
  @autoreleasepool {
    id key = loadKey(blob);
    NSData* data = [NSData dataWithBytes:message.data() length:message.size()];
    NSData* sig = CFBridgingRelease(SecKeyCreateSignature(
        (__bridge SecKeyRef)key, kSecKeyAlgorithmECDSASignatureMessageX962SHA256, (__bridge CFDataRef)data, nullptr));
    if (sig == nil) enclaveFail("secure enclave sign");
    const auto* bytes = static_cast<const std::uint8_t*>(sig.bytes);
    return {bytes, bytes + sig.length};
  }
}

}  // namespace fidolizer
