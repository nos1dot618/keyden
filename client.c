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

#define MAX_RESPONSE_SIZE 1024 * 8
#define MAX_FILE_PATH_SIZE 1024
#define MAX_REQUEST_SIZE 1024
#define MAX_CIPHER_SIZE 256

static State state = State_Unauthenticated;
static char *name = "alice";
static char *secret_key = NULL;
static char *iv = NULL;
static char *request = NULL;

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

static char *handle_server_response(char *response) {
  Steel_Hashmap *server_hashmap = parse_string(response);

  if (Steel_Hashmap_Find(server_hashmap, "state") == 0) {
    printf("error: parameter 'state' not found in server response\n");
    return NULL;
  }
  State state = atoi(Steel_Hashmap_Lookup(server_hashmap, "state"));

  switch (state) {
  case State_Unauthenticated:
    free(request);
    return NULL;
  case State_Challenge_Initiated: {
    char *nonce = Hashmap_Lookup_Or_Null(server_hashmap, "nonce");
    if (!nonce) {
      free(request);
      return NULL;
    }
    char *enc_nonce, *tag;
    keyden_encrypt_wrapper(nonce, secret_key, iv, &enc_nonce, &tag);
    snprintf(request, MAX_REQUEST_SIZE, "state=%d,name=%s,enc_nonce=%s,tag=%s",
             state, name, enc_nonce, tag);
    free(enc_nonce);
    free(tag);
  } break;
  case State_Challenge_Passed:
    exit(EXIT_SUCCESS);
    break;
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

  Steel_Hashmap *secret_key_hashmap = parse_file(KEYS_FILE);
  secret_key = strdup((char *)Steel_Hashmap_Lookup(secret_key_hashmap, name));
  if (!secret_key) {
    printf("error: user '%s' not found in '%s' file\n", name, KEYS_FILE);
    exit(EXIT_FAILURE);
  }
  Steel_Hashmap_Free(secret_key_hashmap);

  Steel_Hashmap *iv_hashmap = parse_file(IVS_FILE);
  iv = strdup((char *)Steel_Hashmap_Lookup(iv_hashmap, name));
  if (!iv) {
    printf("error: user '%s' not found in '%s' file\n", name, IVS_FILE);
    exit(EXIT_FAILURE);
  }
  Steel_Hashmap_Free(iv_hashmap);

  request = (char *)malloc(sizeof(char) * MAX_REQUEST_SIZE);
  request[0] = 0;
  snprintf(request, MAX_REQUEST_SIZE, "state=%d,name=%s,secret_key=%s", state,
           name, secret_key);

  while (state != State_Finish) {
    { // Encrypt the request
      char *enc_message, *tag;
      keyden_encrypt_wrapper(request, secret_key, iv, &enc_message, &tag);
      snprintf(request, MAX_RESPONSE_SIZE, "name=%s,cipher=%s,tag=%s", name,
               enc_message, tag);
      free(tag);
      free(enc_message);
    }
    // Get response from server
    char *enc_response = send_message(IP, KDC_PORT, request);
    // Decrypt response
    Steel_Hashmap *enc_response_hashmap = parse_string(enc_response);
    free(enc_response);
    char *cipher = Hashmap_Lookup_Or_Null(enc_response_hashmap, "cipher");
    char *tag = Hashmap_Lookup_Or_Null(enc_response_hashmap, "tag");
    if (!cipher || !tag) {
      break;
    }
    char *response = keyden_decrypt_wrapper(cipher, tag, secret_key, iv);
    Steel_Hashmap_Free(enc_response_hashmap);
    // Handle client behaviour based on response
    printf("debug: response '%s'\n", response);
    request = handle_server_response(response);
    free(response);
  }

  free(request);
  free(secret_key);
  free(iv);
  return EXIT_SUCCESS;
}
