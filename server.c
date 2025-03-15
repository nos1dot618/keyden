#include <arpa/inet.h>
#include <common.h>
#include <creds_parser.h>
#include <crypto_utils.h>
#include <hashmap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PORT 8080
#define CONNS 5
#define CREDS_FILE SRC_DIR "creds/secret_keys.txt"

#define BUFFER_SIZE 1024
#define MAX_RESPONSE_SIZE 1024 * 8
#define MAX_VALUE_SIZE 1024

static Steel_Hashmap *secret_key_hashmap = NULL;
static Steel_Hashmap *nonce_hashmap = NULL;

static char *handle_client_request(char *request) {
  Steel_Hashmap *client_hashmap = parse_string(request);

  if (Steel_Hashmap_Find(client_hashmap, "state") == 0) {
    printf("error: parameter 'state' not found in client request\n");
    return NULL;
  }
  State state = atoi(Steel_Hashmap_Lookup(client_hashmap, "state"));
  char *name = Hashmap_Lookup_Or_Null(client_hashmap, "name");
  if (!name) {
    return NULL;
  }

  char *response = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
  response[0] = 0;

  if (state == State_Unauthenticated) {
    // Generate nonce for 'challenge response protocol'
    unsigned char nonce_bytes[MAX_VALUE_SIZE];
    keyden_gen_rand_key(nonce_bytes, KEY_SIZE);
    char *nonce = convert_to_hex(nonce_bytes, KEY_SIZE);
    // Store nonce for user in 'nonce_hashmap'
    Steel_Hashmap_Insert(nonce_hashmap, (void *)name, (void *)nonce);
    // Encrypt the response
    snprintf(response, MAX_RESPONSE_SIZE, "state=%d,nonce=%s",
             State_Challenge_Initiated, nonce);
    printf("response '%s'\n", response);
    free(nonce);
  }

  return response;
}

static void *handle_client(void *arg) {
  int client_socket = *(int *)arg;
  free(arg); // Free allocated memory for socket descriptor

  char buffer[BUFFER_SIZE];
  memset(buffer, 0, BUFFER_SIZE);

  // Receive message from client
  read(client_socket, buffer, BUFFER_SIZE);
  printf("debug: message from client '%s'\n", buffer);
  char *response = handle_client_request(buffer);
  if (!response) {
    return NULL;
  }

  // Send response
  printf("strlen response %lu\n", strlen(response));
  send(client_socket, response, strlen(response), 0);

  // Close client socket
  close(client_socket);
  printf("info: client disconnected\n");
  return NULL;
}

int main() {
  secret_key_hashmap = parse_file(CREDS_FILE);
  nonce_hashmap = Steel_Hashmap_Init();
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
  return 0;
}
