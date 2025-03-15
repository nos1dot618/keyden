#ifndef KEYDEN_CREDS_PARSER_H_
#define KEYDEN_CREDS_PARSER_H_

#include "hashmap.h"
#include <stdio.h>

#define MAX_LINE 1024
#define PAIR_DELIM ','
#define KV_DELIM '='

static void parse_internal(char *data, Steel_Hashmap *hashmap, char pair_delim,
                           char kv_delim) {
  char delim_pair[2] = {pair_delim, '\0'};
  char *entry = strtok(data, delim_pair);

  while (entry) {
    char *sep = strchr(entry, kv_delim);
    if (!sep) {
      entry = strtok(NULL, delim_pair);
      continue;
    }

    *sep = '\0';
    char *key = entry;
    char *value = sep + 1;

    if (*value == '\0') {
      fprintf(stderr, "warn: empty value for key '%s'\n", key);
    }

    Steel_Hashmap_Insert(hashmap, key, value);
    entry = strtok(NULL, delim_pair);
  }
}

Steel_Hashmap *parse_file(const char *filename) {
  FILE *file = fopen(filename, "r");
  if (!file) {
    perror("error: failed to open file");
    return NULL;
  }

  char line[MAX_LINE];
  Steel_Hashmap *hashmap = Steel_Hashmap_Init();

  while (fgets(line, sizeof(line), file)) {
    char *newline = strchr(line, '\n');
    if (newline) {
      *newline = 0;
    }
    parse_internal(line, hashmap, '\n', KV_DELIM);
  }

  fclose(file);
  return hashmap;
}

Steel_Hashmap *parse_string(char *input) {
  Steel_Hashmap *hashmap = Steel_Hashmap_Init();
  parse_internal(input, hashmap, PAIR_DELIM, KV_DELIM);
  return hashmap;
}

#endif // KEYDEN_CREDS_PARSER_H_
