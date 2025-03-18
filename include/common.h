#ifndef KEYDEN_COMMON_H_
#define KEYDEN_COMMON_H_

#include <creds_parser.h>
#include <crypto_utils.h>
#include <hashmap.h>

#define KEYS_FILE SRC_DIR "creds/secret_keys.txt"
#define IVS_FILE SRC_DIR "creds/ivs.txt"
#define MAX_MESSAGE_SIZE 1024

typedef enum {
  State_Unauthenticated,
  State_Challenge_Initiated,
  State_Challenge_Passed,
  State_Finish,
} State;

char *Hashmap_Lookup_Or_Null(Steel_Hashmap *hashmap, const char *key) {
  if (Steel_Hashmap_Find(hashmap, (void *)key) == 0) {
    printf("error: parameter '%s' not found\n", key);
    return NULL;
  }
  return Steel_Hashmap_Lookup(hashmap, (void *)key);
}

inline void or_free(void *ptr) {
  if (ptr) {
    free(ptr);
  }
}

static char *encrypt_message_helper(Steel_Hashmap *secret_key_hashmap,
                                    Steel_Hashmap *iv_hashmap, char *name,
                                    char *message, char *prefix) {
  char *secret_key = strdup(Hashmap_Lookup_Or_Null(secret_key_hashmap, name));
  char *iv = strdup(Hashmap_Lookup_Or_Null(iv_hashmap, name));
  if (!secret_key || !iv) {
    or_free(secret_key);
    or_free(iv);
    return NULL;
  }
  char *enc_message = (char *)malloc(sizeof(char) * MAX_MESSAGE_SIZE);
  char *tag = (char *)malloc(sizeof(char) * MAX_MESSAGE_SIZE);
  keyden_encrypt_wrapper(message, secret_key, iv, &enc_message, &tag);
  char *out = (char *)malloc(sizeof(char) * MAX_MESSAGE_SIZE);
  snprintf(out, MAX_MESSAGE_SIZE, "name=%s,%scipher=%s,%stag=%s", name, prefix,
           enc_message, prefix, tag);
  free(tag);
  free(enc_message);
  return out;
}

static char *decrypt_message_helper(Steel_Hashmap *secret_key_hashmap,
                                    Steel_Hashmap *iv_hashmap,
                                    char *enc_message, char *prefix) {
  Steel_Hashmap *enc_message_hashmap = parse_string(enc_message);
  char *name = Hashmap_Lookup_Or_Null(enc_message_hashmap, "name");
  char buffer[32];
  snprintf(buffer, 32, "%scipher", prefix);
  char *cipher = Hashmap_Lookup_Or_Null(enc_message_hashmap, buffer);
  snprintf(buffer, 32, "%stag", prefix);
  char *tag = Hashmap_Lookup_Or_Null(enc_message_hashmap, buffer);
  if (!name || !cipher || !tag) {
    Steel_Hashmap_Free(enc_message_hashmap);
    return NULL;
  }
  // Get client secret key and IV
  char *secret_key = Hashmap_Lookup_Or_Null(secret_key_hashmap, name);
  char *iv = Hashmap_Lookup_Or_Null(iv_hashmap, name);
  if (!secret_key || !iv) {
    Steel_Hashmap_Free(enc_message_hashmap);
    return NULL;
  }
  char *message = keyden_decrypt_wrapper(cipher, tag, secret_key, iv);
  Steel_Hashmap_Free(enc_message_hashmap);
  return message;
}

#endif // KEYDEN_COMMON_H_
