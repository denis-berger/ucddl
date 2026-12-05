// SPDX-License-Identifier: Zlib
// Copyright (c) 2026 Denis Berger

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>

#include "crypto.h"

bool hkdf_sha256(const uint8_t *salt, size_t salt_len, const uint8_t *ikm, size_t ikm_len, const uint8_t *info,
                 size_t info_len, uint8_t *out, size_t out_len)
{
	EVP_KDF     *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
	EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
	OSSL_PARAM   params[] = {
		OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)salt, salt_len),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, (void *)ikm, ikm_len),
		OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, info_len),
		OSSL_PARAM_construct_end(),
	};
	bool ok = ctx != NULL && EVP_KDF_derive(ctx, out, out_len, params) == 1;

	EVP_KDF_CTX_free(ctx);
	EVP_KDF_free(kdf);
	return ok;
}

// Encrypt: the tag is written after out. Decrypt: tag is checked
static bool ccm(bool enc, const uint8_t *key, const uint8_t *nonce, const uint8_t *aad, size_t aad_len,
                const uint8_t *in, size_t len, uint8_t *out, const uint8_t *tag)
{
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	int             n;
	bool            ok = ctx != NULL && EVP_CipherInit_ex(ctx, EVP_aes_128_ccm(), NULL, NULL, NULL, enc) == 1 &&
	          EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, AEAD_NONCE, NULL) == 1 &&
	          EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, AEAD_TAG, enc ? NULL : (void *)tag) == 1 &&
	          EVP_CipherInit_ex(ctx, NULL, NULL, key, nonce, enc) == 1 &&
	          EVP_CipherUpdate(ctx, NULL, &n, NULL, (int)len) == 1 &&		// CCM needs the length first
	          EVP_CipherUpdate(ctx, NULL, &n, aad, (int)aad_len) == 1 &&
	          EVP_CipherUpdate(ctx, out, &n, in, (int)len) == 1;		// decrypt: false if the tag is wrong

	if (ok && enc)
		ok = EVP_CipherFinal_ex(ctx, out + n, &n) == 1
			 && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, AEAD_TAG, out + len) == 1;
	EVP_CIPHER_CTX_free(ctx);
	return ok;
}

bool aead_encrypt(const uint8_t key[AEAD_KEY], const uint8_t nonce[AEAD_NONCE], const uint8_t *aad, size_t aad_len,
                  const uint8_t *in, size_t len, uint8_t *out)
{
	return ccm(true, key, nonce, aad, aad_len, in, len, out, NULL);
}

bool aead_decrypt(const uint8_t key[AEAD_KEY], const uint8_t nonce[AEAD_NONCE], const uint8_t *aad, size_t aad_len,
                  const uint8_t *in, size_t len, uint8_t *out)
{
	return len >= AEAD_TAG && ccm(false, key, nonce, aad, aad_len, in, len - AEAD_TAG, out, in + len - AEAD_TAG);
}
