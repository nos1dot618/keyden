#include <crypto_utils.h>
#include <stdlib.h>

int main() {
  const unsigned char original[] = "Hello, World!";
  size_t original_size = sizeof(original) - 1;

  // Convert binary to hex
  char *hex = bin2hex(original, original_size);
  if (!hex) {
    printf("error: bin2hex failed\n");
    return EXIT_FAILURE;
  }

  printf("debug: original hex '%s'\n", hex);

  // Convert hex back to binary
  size_t converted_size;
  unsigned char *converted = hex2bin(hex, &converted_size);
  free(hex);

  if (!converted) {
    printf("error: hex2bin failed\n");
    return EXIT_FAILURE;
  }

  printf("debug: converted hex '%s'\n", converted);

  // Compare original and converted binary
  if (converted_size == original_size &&
      memcmp(original, converted, original_size) == 0) {
    free(converted);
    return EXIT_SUCCESS;
  } else {
    free(converted);
    return EXIT_FAILURE;
  }

  free(converted);
  return EXIT_SUCCESS;
}
