#include <arpa/inet.h>
#include <common.h>
#include <creds_parser.h>
#include <crypto_utils.h>
#include <hashmap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PORT 8081
#define CONNS 5

#define BUFFER_SIZE 1024
#define MAX_RESPONSE_SIZE 1024 * 8
#define MAX_VALUE_SIZE 1024
#define MAX_CIPHER_SIZE 256

static Steel_Hashmap *secret_key_hashmap = NULL;
static Steel_Hashmap *iv_hashmap = NULL;

static char *encrypt_message_helper(char *name, char *message, char *prefix) {
  char *secret_key = strdup(Hashmap_Lookup_Or_Null(secret_key_hashmap, name));
  char *iv = strdup(Hashmap_Lookup_Or_Null(iv_hashmap, name));
  if (!secret_key || !iv) {
    or_free(secret_key);
    or_free(iv);
    return NULL;
  }
  char *enc_message = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
  char *tag = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
  keyden_encrypt_wrapper(message, secret_key, iv, &enc_message, &tag);
  char *out = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
  snprintf(out, MAX_RESPONSE_SIZE, "%scipher=%s,%stag=%s", prefix, enc_message,
           prefix, tag);
  free(tag);
  free(enc_message);
  return out;
}

static void *handle_client(void *arg) {
  int client_socket = *(int *)arg;
  free(arg); // Free allocated memory for socket descriptor
  char buffer[BUFFER_SIZE];
  memset(buffer, 0, BUFFER_SIZE);

  // Receive message from client
  read(client_socket, buffer, BUFFER_SIZE);

  // Decrypt request
  Steel_Hashmap *enc_request_hashmap = parse_string(buffer);
  char *name = Hashmap_Lookup_Or_Null(enc_request_hashmap, "name");
  char *cipher = Hashmap_Lookup_Or_Null(enc_request_hashmap, "cipher");
  char *tag = Hashmap_Lookup_Or_Null(enc_request_hashmap, "tag");
  // Get client secret key and IV
  char *secret_key = Hashmap_Lookup_Or_Null(secret_key_hashmap, name);
  char *iv = Hashmap_Lookup_Or_Null(iv_hashmap, name);
  if (!secret_key || !iv) {
    close(client_socket);
    Steel_Hashmap_Free(enc_request_hashmap);
    return NULL;
  }
  if (!cipher || !tag) {
    close(client_socket);
    printf("error: invalid request format, expected 'cipher=%%s,tag%%s'\n");
    return NULL;
  }
  char *request = keyden_decrypt_wrapper(cipher, tag, secret_key, iv);
  Steel_Hashmap_Free(enc_request_hashmap);
  // Handle client request
  printf("debug: request from client '%s'\n", request);
  char *response = handle_client_request(request);
  if (!response) {
    return NULL;
  }
  // Send response
  send(client_socket, response, strlen(response), 0);
  // Close client socket
  close(client_socket);
  printf("info: client disconnected\n");
  return NULL;
}

int main() {
  secret_key_hashmap = parse_file(KEYS_FILE);
  iv_hashmap = parse_file(IVS_FILE);

  int server_fd, *new_socket;
  struct sockaddr_in address;
  socklen_t addrlen = sizeof(address);
  int opt = 1;

  // Create socket
  if ((server_fd = socket(AF_INET, SOCK_STREAM, 0)) == 0) {
    perror("error: socket failed");
    exit(EXIT_FAILURE);
  }

  // Set socket options to reuse the address and port
  if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt))) {
    perror("error: setsockopt failed");
    exit(EXIT_FAILURE);
  }

  // Bind socket to port
  address.sin_family = AF_INET;
  address.sin_addr.s_addr = INADDR_ANY;
  address.sin_port = htons(PORT);

  if (bind(server_fd, (struct sockaddr *)&address, sizeof(address)) < 0) {
    perror("error: bind failed");
    exit(EXIT_FAILURE);
  }

  // Listen for connections
  if (listen(server_fd, CONNS) < 0) {
    perror("error: listen failed");
    exit(EXIT_FAILURE);
  }

  printf("info: server listening on port '%d'\n", PORT);

  while (1) {
    new_socket = malloc(sizeof(int));
    *new_socket = accept(server_fd, (struct sockaddr *)&address, &addrlen);
    if (new_socket < 0) {
      perror("error: accept failed");
      // Don't exit, just continue listening
      continue;
    }

    printf("info: client connected\n");

    pthread_t thread;
    if (pthread_create(&thread, NULL, handle_client, new_socket) != 0) {
      perror("error: thread creation failed");
      close(*new_socket);
      free(new_socket);
    } else {
      pthread_detach(thread); // Detach thread so it cleans up automatically
    }
  }

  // Close the server socket (unreachable)
  close(server_fd);
  Steel_Hashmap_Free(secret_key_hashmap);
  Steel_Hashmap_Free(iv_hashmap);
  return 0;
}
