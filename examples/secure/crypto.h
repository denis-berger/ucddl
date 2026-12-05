// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

// The crypto that secure.c needs. crypto-openssl.c for a computer; on a device, the same with PSA Crypto, mbedTLS
// or the AES of the chip.

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define AEAD_KEY   16		// AES-CCM-16-64-128, COSE algorithm 10
#define AEAD_NONCE 13
#define AEAD_TAG   8

// HKDF with SHA-256, RFC 5869
bool hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *info,
                 size_t info_len, uint8_t *out, size_t out_len);

// out: the ciphertext, then the tag. out_len: len + AEAD_TAG
bool aead_encrypt(const uint8_t key[AEAD_KEY], const uint8_t nonce[AEAD_NONCE], const uint8_t *aad, size_t aad_len,
                  const uint8_t *in, size_t len, uint8_t *out);

// in: the ciphertext, then the tag. out: len - AEAD_TAG bytes. false: wrong tag, out must not be used
bool aead_decrypt(const uint8_t key[AEAD_KEY], const uint8_t nonce[AEAD_NONCE], const uint8_t *aad, size_t aad_len,
                  const uint8_t *in, size_t len, uint8_t *out);
