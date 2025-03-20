#ifndef KEYDEN_PRNSRV_UTLIS_H_
#define KEYDEN_PRNSRV_UTLIS_H_

#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define TMP_TEXT "temp_input.txt"
#define TMP_PS "temp_output.ps"
#define TMP_PDF "temp_output.pdf"

void text_to_pdf(const char *text, unsigned char **pdf_data, size_t *pdf_size) {
  // Step 1: Write text to a temporary file
  FILE *file = fopen(TMP_TEXT, "w");
  if (!file) {
    perror("Failed to open temp file");
    return;
  }
  fputs(text, file);
  fclose(file);

  // Step 2: Convert text to PostScript using enscript
  char enscript_cmd[256];
  snprintf(enscript_cmd, sizeof(enscript_cmd),
           "enscript --no-header -B %s -o %s", TMP_TEXT, TMP_PS);
  if (system(enscript_cmd) == -1) {
    perror("enscript failed");
    return;
  }

  // Step 3: Convert PostScript to PDF using ps2pdf
  char ps2pdf_cmd[256];
  snprintf(ps2pdf_cmd, sizeof(ps2pdf_cmd), "ps2pdf %s %s", TMP_PS, TMP_PDF);
  if (system(ps2pdf_cmd) == -1) {
    perror("ps2pdf failed");
    return;
  }

  // Step 4: Read the generated PDF into memory
  FILE *pdf_file = fopen(TMP_PDF, "rb");
  if (!pdf_file) {
    perror("Failed to open PDF file");
    return;
  }

  fseek(pdf_file, 0, SEEK_END);
  *pdf_size = ftell(pdf_file);
  rewind(pdf_file);

  *pdf_data = malloc(*pdf_size);
  if (!*pdf_data) {
    perror("Memory allocation failed");
    fclose(pdf_file);
    return;
  }

  fread(*pdf_data, 1, *pdf_size, pdf_file);
  fclose(pdf_file);

  // Step 5: Clean up temporary files
  remove(TMP_TEXT);
  remove(TMP_PS);
  remove(TMP_PDF);
}

#endif // KEYDEN_PRNSRV_UTLIS_H_
