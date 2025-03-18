#ifndef KEYDEN_COMMON_H_
#define KEYDEN_COMMON_H_

#include <crypto_utils.h>
#include <hashmap.h>

#define KEYS_FILE SRC_DIR "creds/secret_keys.txt"
#define IVS_FILE SRC_DIR "creds/ivs.txt"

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

#endif // KEYDEN_COMMON_H_
