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
#define KDC_CREDS_FILE SRC_DIR "creds/kdc.txt"

#define BUFFER_SIZE 1024
#define MAX_VALUE_SIZE 1024

static Steel_Hashmap *hashmap = NULL;

static char *handle_client_request(char *request) {
  Steel_Hashmap *client_hashmap = parse_string(request);

  if (Steel_Hashmap_Find(client_hashmap, "state") == 0) {
    printf("error: parameter 'state' not found in client request\n");
    return NULL;
  }
  State state = atoi(Steel_Hashmap_Lookup(client_hashmap, "state"));

  if (state == State_Unauthenticated) {
    unsigned char nonce_bytes[MAX_VALUE_SIZE];
    keyden_gen_rand_key(nonce_bytes, KEY_SIZE);
    char *nonce = convert_to_hex(nonce_bytes, KEY_SIZE);
    printf("debug: nonce '%s'\n", nonce);
    // generate nonce
    // store nonce for user in some hashmap
    // send nonce back to user
    free(nonce);
  }

  return "hello from server";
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
  hashmap = parse_file(KDC_CREDS_FILE);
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
  Steel_Hashmap_Free(hashmap);
  return 0;
}
