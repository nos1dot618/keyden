#include <arpa/inet.h>
#include <creds_parser.h>
#include <crypto_utils.h>
#include <ctype.h>
#include <hashmap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define PORT 8080
#define BUFFER_SIZE 1024
#define CONNS 5
#define KDC_CREDS_FILE SRC_DIR "creds/kdc.txt"

static Steel_Hashmap *hashmap;

void *handle_client(void *arg) {
  int client_socket = *(int *)arg;
  free(arg); // Free allocated memory for socket descriptor

  char buffer[BUFFER_SIZE];
  memset(buffer, 0, BUFFER_SIZE);

  // Receive message from client
  read(client_socket, buffer, BUFFER_SIZE);
  printf("info: message from client '%s'\n", buffer);

  // Perform some action based on client input
  // For example, just echo back in uppercase
  for (int i = 0; buffer[i]; i++) {
    buffer[i] = toupper(buffer[i]);
  }

  // Send response
  send(client_socket, buffer, strlen(buffer), 0);

  // Close client socket
  close(client_socket);
  printf("info: client disconnected\n");

  return NULL;
}

int main() {
  hashmap = parse(KDC_CREDS_FILE);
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
