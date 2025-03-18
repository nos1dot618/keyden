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
    unsigned char *ciphertext =
        (unsigned char *)malloc(sizeof(unsigned char) * MAX_CIPHER_SIZE);
    unsigned char *tag =
        (unsigned char *)malloc(sizeof(unsigned char) * MAX_CIPHER_SIZE);
    int ciphertext_len = keyden_encrypt_aes_gcm(
        (unsigned char *)nonce, strlen(nonce), (unsigned char *)secret_key,
        (unsigned char *)iv, ciphertext, tag);
    char *encrypted_nonce = convert_to_hex(ciphertext, ciphertext_len);
    char *hex_tag = convert_to_hex(tag, TAG_SIZE);
    free(ciphertext);
    free(tag);
    snprintf(request, MAX_REQUEST_SIZE,
             "state=%d,name=%s,encrypted_nonce=%s,tag=%s", state, name,
             encrypted_nonce, hex_tag);
    free(encrypted_nonce);
    free(hex_tag);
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

  Steel_Hashmap *secret_key_hashmap = parse_file(KEYS_FILE);
  secret_key = strdup((char *)Steel_Hashmap_Lookup(secret_key_hashmap, name));
  if (!secret_key) {
    printf("error: user '%s' not found in '%s' file\n", name, KEYS_FILE);
    exit(EXIT_FAILURE);
  }
  Steel_Hashmap_Free(secret_key_hashmap);

  Steel_Hashmap *iv_hashmap = parse_file(KEYS_FILE);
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
    printf("debug: request '%s'\n", request);
    char *response = send_message(IP, KDC_PORT, request);
    printf("debug: response '%s'\n", response);
    request = handle_server_response(response);
    free(response);
  }

  free(request);
  free(secret_key);
  free(iv);
  return EXIT_SUCCESS;
}
