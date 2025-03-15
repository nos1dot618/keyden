#ifndef KEYDEN_COMMON_H_
#define KEYDEN_COMMON_H_

#include <hashmap.h>

typedef enum {
  State_Unauthenticated,
  State_Challenge_Initiated,
} State;

char *Hashmap_Lookup_Or_Null(Steel_Hashmap *hashmap, const char *key) {
  if (Steel_Hashmap_Find(hashmap, (void *)key) == 0) {
    printf("error: parameter '%s' not found\n", key);
    return NULL;
  }
  return Steel_Hashmap_Lookup(hashmap, (void *)key);
}

#endif // KEYDEN_COMMON_H_
