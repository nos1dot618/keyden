#ifndef KEYDEN_CRYPTO_H_
#define KEYDEN_CRYPTO_H_

#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

#define KEY_SIZE 32 // AES 256 bits (32 bytes)
#define IV_SIZE 12
#define TAG_SIZE 16

#define keyden_gen_rand_key(key, size) (RAND_bytes(key, size))

char *convert_to_hex(const unsigned char *bytes, size_t size) {
  char *hex_out = (char *)malloc(sizeof(unsigned char) * (2 * size + 1));
  for (size_t i = 0; i < size; i++) {
    sprintf(&hex_out[i * 2], "%02x", bytes[i]);
  }
  hex_out[size * 2] = 0;
  return hex_out;
}

// Encrypt using AES-GCM
int keyden_encrypt_aes_gcm(const unsigned char *plaintext,
                           const int plaintext_len, const unsigned char *key,
                           const unsigned char *iv, unsigned char *ciphertext,
                           unsigned char *tag) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len, ciphertext_len = 0;

  EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
  EVP_EncryptUpdate(ctx, ciphertext, &len, plaintext, plaintext_len);
  ciphertext_len += len;
  EVP_EncryptFinal_ex(ctx, ciphertext + ciphertext_len, &len);
  ciphertext_len += len;
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, TAG_SIZE, tag);

  EVP_CIPHER_CTX_free(ctx);
  return ciphertext_len;
}

// Decrypt using AES-GCM
int keyden_decrypt_aes_gcm(const unsigned char *ciphertext,
                           const int ciphertext_len, const unsigned char *key,
                           const unsigned char *iv, const unsigned char *tag,
                           unsigned char *plaintext) {
  EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
  int len, plaintext_len = 0;

  EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv);
  EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len);
  plaintext_len += len;
  EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, TAG_SIZE, (void *)tag);
  int ret = EVP_DecryptFinal_ex(ctx, plaintext + plaintext_len, &len);

  EVP_CIPHER_CTX_free(ctx);
  return (ret > 0) ? plaintext_len + len : -1;
}

#endif // KEYDEN_CRYPTO_H_
