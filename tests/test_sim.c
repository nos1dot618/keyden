#include <crypto_utils.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main() {
  unsigned char key[KEY_SIZE];
  unsigned char iv[IV_SIZE];

  // Generate random key and IV
  keyden_gen_rand_key(key, KEY_SIZE);
  keyden_gen_rand_key(iv, IV_SIZE);

  char *key_hex = bin2hex(key, KEY_SIZE);
  char *iv_hex = bin2hex(iv, IV_SIZE);
  char *plaintext = "Hello, Keyden Crypto!";
  char *ciphertext_hex, *tag_hex;

  printf("Plaintext: %s\n", plaintext);

  // Encrypt
  keyden_encrypt_wrapper(plaintext, key_hex, iv_hex, &ciphertext_hex, &tag_hex);

  printf("Ciphertext (hex): %s\n", ciphertext_hex);
  printf("Tag (hex): %s\n", tag_hex);

  // Decrypt
  char *decrypted =
      keyden_decrypt_wrapper(ciphertext_hex, tag_hex, key_hex, iv_hex);
  if (decrypted) {
    printf("Decrypted: %s\n", decrypted);
    free(decrypted);
  } else {
    printf("Decryption failed!\n");
    free(ciphertext_hex);
    free(tag_hex);
    free(key_hex);
    free(iv_hex);
    return EXIT_FAILURE;
  }

  free(ciphertext_hex);
  free(tag_hex);
  free(key_hex);
  free(iv_hex);

  return EXIT_SUCCESS;
}
