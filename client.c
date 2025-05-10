#include <arpa/inet.h>
#include <common.h>
#include <creds_parser.h>
#include <crypto_utils.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IP "127.0.0.1"
#define KDC_PORT 8080
#define PRNSRV_PORT 8081

#define MAX_RESPONSE_SIZE 1024 * 8
#define PDF_BUFFER_SIZE 40960
#define MAX_FILE_PATH_SIZE 1024
#define MAX_REQUEST_SIZE 1024
#define MAX_CIPHER_SIZE 256
#define PDF_TEXT "hey convert this to pdf"
#define OUT_FILE "output.pdf"

static State state = State_Unauthenticated;
static int port = KDC_PORT;
static char *name = "alice";
static char *secret_key = NULL;
static char *iv = NULL;
static char *request = NULL;
static char *prnsrv_key = NULL;
static char *out_filepath = OUT_FILE;

static char *send_message(const char *ip, const int port, const char *message) {
  int sock;
  struct sockaddr_in server_addr;

  // Create socket
  if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    perror("error: socket failed");
    exit(EXIT_FAILURE);
  }

  server_addr.sin_family = AF_INET;
  server_addr.sin_port = htons(port);

  // Convert IPv4 address from text to binary
  if (inet_pton(AF_INET, ip, &server_addr.sin_addr) <= 0) {
    perror("error: invalid address/address not supported");
    exit(EXIT_FAILURE);
  }

  // Connect to server
  if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
    perror("error: connection failed");
    exit(EXIT_FAILURE);
  }

  // Send message
  send(sock, message, strlen(message), 0);

  // Receive response
  char *buffer = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
  memset(buffer, 0, MAX_RESPONSE_SIZE);
  read(sock, buffer, MAX_RESPONSE_SIZE);

  // Close socket
  close(sock);
  return buffer;
}

static char *send_message_to_prnsrv(const char *ip, const char *message) {
  int sock;
  struct sockaddr_in server_addr;

  // Create socket
  if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    perror("error: socket failed");
    exit(EXIT_FAILURE);
  }

  server_addr.sin_family = AF_INET;
  server_addr.sin_port = htons(port);

  // Convert IPv4 address from text to binary
  if (inet_pton(AF_INET, ip, &server_addr.sin_addr) <= 0) {
    perror("error: invalid address/address not supported");
    exit(EXIT_FAILURE);
  }

  // Connect to server
  if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
    perror("error: connection failed");
    exit(EXIT_FAILURE);
  }

  // Send message
  send(sock, message, MAX_REQUEST_SIZE, 0);
  // Verification pased
  // TODO: Encrypt
  send(sock, PDF_TEXT, strlen(PDF_TEXT), 0);

  // Receive response
  char *buffer = (char *)malloc(sizeof(char) * PDF_BUFFER_SIZE);
  memset(buffer, 0, PDF_BUFFER_SIZE);
  size_t pdf_size;
  read(sock, &pdf_size, sizeof(size_t));
  read(sock, buffer, pdf_size);

  // Save to a PDF file for testing
  FILE *fp = fopen(out_filepath, "wb");
  fwrite(buffer, 1, pdf_size, fp);
  fclose(fp);

  // Close socket
  close(sock);
  free(buffer);
  printf("info: PDF of size '%lu bytes' saved to '%s'\n", pdf_size, out_filepath);
  return NULL;
}

static char *handle_server_response(char *response) {
  Steel_Hashmap *server_hashmap = parse_string(response);

  if (Steel_Hashmap_Find(server_hashmap, "state") == 0) {
    printf("error: parameter 'state' not found in server response\n");
    return NULL;
  }
  State state = atoi(Steel_Hashmap_Lookup(server_hashmap, "state"));

  switch (state) {
  case State_Unauthenticated:
    return NULL;
  case State_Challenge_Initiated: {
    char *nonce = Hashmap_Lookup_Or_Null(server_hashmap, "nonce");
    if (!nonce) {
      return NULL;
    }
    char *enc_nonce, *tag;
    keyden_encrypt_wrapper(nonce, secret_key, iv, &enc_nonce, &tag);
    snprintf(request, MAX_REQUEST_SIZE, "state=%d,name=%s,enc_nonce=%s,tag=%s",
             state, name, enc_nonce, tag);
    free(enc_nonce);
    free(tag);
  } break;
  case State_Challenge_Passed: {
    char *ticket_cipher =
        Hashmap_Lookup_Or_Null(server_hashmap, "ticket_cipher");
    char *ticket_tag = Hashmap_Lookup_Or_Null(server_hashmap, "ticket_tag");
    prnsrv_key = strdup(Hashmap_Lookup_Or_Null(server_hashmap, "shared_key"));
    if (!ticket_cipher || !ticket_tag || !prnsrv_key) {
      return NULL;
    }
    snprintf(request, MAX_REQUEST_SIZE,
             "name=%s,ticket_cipher=%s,ticket_tag=%s", "prnsrv", ticket_cipher,
             ticket_tag);
    port = PRNSRV_PORT;
  } break;
  case State_Finish:
    break;
  }

  Steel_Hashmap_Free(server_hashmap);
  return request;
}

int main(int argc, char *argv[]) {
  if (argc > 1) {
    name = argv[1];
  }

  if (argc > 2) {
    out_filepath = argv[2];
  }

  Steel_Hashmap *secret_key_hashmap = parse_file(KEYS_FILE);
  Steel_Hashmap *iv_hashmap = parse_file(IVS_FILE);

  secret_key = strdup((char *)Steel_Hashmap_Lookup(secret_key_hashmap, name));
  if (!secret_key) {
    printf("error: user '%s' not found in '%s' file\n", name, KEYS_FILE);
    exit(EXIT_FAILURE);
  }
  iv = strdup((char *)Steel_Hashmap_Lookup(iv_hashmap, name));
  if (!iv) {
    printf("error: user '%s' not found in '%s' file\n", name, IVS_FILE);
    exit(EXIT_FAILURE);
  }

  request = (char *)malloc(sizeof(char) * MAX_REQUEST_SIZE);
  memset(request, 0, MAX_REQUEST_SIZE);
  snprintf(request, MAX_REQUEST_SIZE, "state=%d,name=%s", state, name);

  while (state != State_Finish) {
    { // Encrypt the request
      char *enc_request = encrypt_message_helper(secret_key_hashmap, iv_hashmap,
                                                 name, request, "");
      free(request);
      request = enc_request;
    }
    // Get response from server
    char *enc_response = (port == KDC_PORT)
                             ? send_message(IP, port, request)
                             : send_message_to_prnsrv(IP, request);
    if (!enc_response) {
      goto Cleanup;
    }
    // Decrypt response
    char *response = decrypt_message_helper(secret_key_hashmap, iv_hashmap,
                                            enc_response, "");
    // Handle client behaviour based on response
    printf("debug: response '%s'\n", response);
    request = handle_server_response(response);
    free(response);
    free(enc_response);
  }
Cleanup:
  free(request);
  free(secret_key);
  free(iv);
  Steel_Hashmap_Free(secret_key_hashmap);
  Steel_Hashmap_Free(iv_hashmap);

  return EXIT_SUCCESS;
}
