#ifndef KEYDEN_CRYPTO_H_
#define KEYDEN_CRYPTO_H_

#include <ctype.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <string.h>

#define KEY_SIZE 32 // AES 256 bits (32 bytes)
#define IV_SIZE 12
#define TAG_SIZE 16

#define keyden_gen_rand_key(key, size) (RAND_bytes(key, size))
#define keyden_crypto_error()                                                  \
  (printf("openssl error: %s\n", ERR_error_string(ERR_get_error(), NULL)))

char *bin2hex(const unsigned char *bytes, size_t size) {
  char *hex_out = (char *)malloc(sizeof(unsigned char) * (2 * size + 1));
  for (size_t i = 0; i < size; i++) {
    sprintf(&hex_out[i * 2], "%02x", bytes[i]);
  }
  hex_out[size * 2] = 0;
  return hex_out;
}

unsigned char *hex2bin(const char *hex, size_t *out_size) {
  size_t hex_len = 0;
  while (hex[hex_len] != '\0') {
    if (!isxdigit(hex[hex_len])) {
      printf("error: invalid hex character '%c'\n", hex[hex_len]);
      return NULL;
    }
    hex_len++;
  }
  if (hex_len % 2 != 0) {
    printf("error: hex string must have an even length\n");
    return NULL;
  }
  size_t bin_size = hex_len / 2;
  unsigned char *bin =
      (unsigned char *)malloc(sizeof(unsigned char) * (bin_size + 1));
  for (size_t i = 0; i < bin_size; i++) {
    sscanf(&hex[i * 2], "%2hhx", &bin[i]);
  }
  bin[bin_size] = 0;
  if (out_size) {
    *out_size = bin_size;
  }
  return bin;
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

void keyden_encrypt_wrapper(const char *plaintext, const char *key_hex,
                            const char *iv_hex, char **ciphertext_hex,
                            char **tag_hex) {
  unsigned char tag[TAG_SIZE];
  size_t key_bin_size, iv_bin_size;
  // Convert hex key and IV to binary
  unsigned char *key_bin = hex2bin(key_hex, &key_bin_size);
  unsigned char *iv_bin = hex2bin(iv_hex, &iv_bin_size);
  // Encrypt
  int plaintext_len = strlen(plaintext);
  unsigned char ciphertext[plaintext_len + TAG_SIZE];
  int ciphertext_len =
      keyden_encrypt_aes_gcm((unsigned char *)plaintext, plaintext_len, key_bin,
                             iv_bin, ciphertext, tag);
  // Cleanup
  if (*ciphertext_hex) {
	  free(*ciphertext_hex);
  }
  *ciphertext_hex = bin2hex(ciphertext, ciphertext_len);
  if (*tag_hex) {
	  free(*tag_hex);
  }
  *tag_hex = bin2hex(tag, TAG_SIZE);
  free(key_bin);
  free(iv_bin);
}

char *keyden_decrypt_wrapper(const char *ciphertext_hex, const char *tag_hex,
                             const char *key_hex, const char *iv_hex) {
  size_t key_bin_size, iv_bin_size, ciphertext_bin_size, tag_bin_size;
  // Convert hex key, IV, ciphertext, and tag to binary
  unsigned char *key_bin = hex2bin(key_hex, &key_bin_size);
  unsigned char *iv_bin = hex2bin(iv_hex, &iv_bin_size);
  unsigned char *ciphertext_bin = hex2bin(ciphertext_hex, &ciphertext_bin_size);
  unsigned char *tag_bin = hex2bin(tag_hex, &tag_bin_size);
  // Decrypt plaintext
  unsigned char decrypted[ciphertext_bin_size + 1];
  int decrypted_len = keyden_decrypt_aes_gcm(
      ciphertext_bin, ciphertext_bin_size, key_bin, iv_bin, tag_bin, decrypted);
  // Cleanup
  free(key_bin);
  free(iv_bin);
  free(ciphertext_bin);
  free(tag_bin);
  if (decrypted_len < 0)
    return NULL;
  decrypted[decrypted_len] = 0;
  return strdup((char *)decrypted);
}

#endif // KEYDEN_CRYPTO_H_
