#include "crypto_utils.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
  unsigned char key[KEY_SIZE];
  unsigned char iv[IV_SIZE];
  unsigned char tag[TAG_SIZE];

  // Generate random key and IV
  keyden_gen_rand_key(key, KEY_SIZE);
  keyden_gen_rand_key(iv, IV_SIZE);

  char *plaintext = "Hello, Keyden Crypto!";
  int plaintext_len = strlen(plaintext);

  // Allocate memory for ciphertext
  unsigned char ciphertext[plaintext_len + TAG_SIZE];
  unsigned char decrypted[plaintext_len + 1];

  printf("Plaintext: %s\n", plaintext);

  // Encrypt
  int ciphertext_len = keyden_encrypt_aes_gcm(
      (unsigned char *)plaintext, plaintext_len, key, iv, ciphertext, tag);
  printf("Ciphertext: ");
  for (int i = 0; i < ciphertext_len; i++) {
    printf("%02x", ciphertext[i]);
  }
  printf("\n");

  int decrypted_len = keyden_decrypt_aes_gcm(ciphertext, ciphertext_len, key,
                                             iv, tag, decrypted);

  if (decrypted_len >= 0) {
    decrypted[decrypted_len] = 0;
    printf("Decrypted: %s\n", decrypted);
  } else {
    return EXIT_FAILURE;
  }

  return EXIT_SUCCESS;
}
