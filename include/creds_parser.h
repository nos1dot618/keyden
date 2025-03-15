#ifndef KEYDEN_CREDS_PARSER_H_
#define KEYDEN_CREDS_PARSER_H_

#include "hashmap.h"
#include <stdio.h>

#define MAX_LINE 1024

Steel_Hashmap *parse(const char *filename) {
  FILE *file = fopen(filename, "r");
  if (!file) {
    perror("error: failed to open file");
    return NULL;
  }

  char line[MAX_LINE];
  Steel_Hashmap *hashmap = Steel_Hashmap_Init();

  while (fgets(line, sizeof(line), file)) {
    char *sep = strchr(line, '=');
    if (!sep)
      continue;

    *sep = '\0';
    char *key = line;
    char *value = sep + 1;

    // Remove newline from value
    char *newline = strchr(value, '\n');
    if (newline)
      *newline = '\0';

    Steel_Hashmap_Insert(hashmap, key, value);
  }

  fclose(file);
  return hashmap;
}

/* int main(int argc, char *argv[]) { */

/*   // Print stored values */
/*   for (size_t i = 0; i < Steel_Hashmap_Size; ++i) { */
/*     Steel_Hashmap_Entry *entry = hashmap->table[i]; */
/*     while (entry) { */
/*       printf("%s = %s\n", (char *)entry->key, (char *)entry->value); */
/*       entry = entry->next; */
/*     } */
/*   } */

/*   Steel_Hashmap_Free(hashmap); */
/*   return 0; */
/* } */

#endif // KEYDEN_CREDS_PARSER_H_
