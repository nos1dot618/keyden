#include <arpa/inet.h>
#include <common.h>
#include <creds_parser.h>
#include <crypto_utils.h>
#include <hashmap.h>
#include <prnsrv_utils.h>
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

static void *handle_client(void *arg) {
  int client_socket = *(int *)arg;
  free(arg); // Free allocated memory for socket descriptor
  char buffer[BUFFER_SIZE];
  memset(buffer, 0, BUFFER_SIZE);
  // Receive message from client
  read(client_socket, buffer, BUFFER_SIZE);
  Steel_Hashmap *ticket_hashmap = parse_string(strdup(buffer));
  char *client_name = strdup(Hashmap_Lookup_Or_Null(ticket_hashmap, "name"));
  Steel_Hashmap_Free(ticket_hashmap);
  // Decrypt request
  char *request =
      decrypt_message_helper(secret_key_hashmap, iv_hashmap, buffer, "");
  char *ticket = decrypt_message_helper(secret_key_hashmap, iv_hashmap, request,
                                        "ticket_");
  free(request);
  printf("debug: ticket '%s'\n", ticket);
  // Compare names
  ticket_hashmap = parse_string(ticket);
  free(ticket);
  char *name = Hashmap_Lookup_Or_Null(ticket_hashmap, "name");
  if (strcmp(client_name, name) != 0) {
    printf("error: client verification failed: name does not match %s, %s\n",
           client_name, name);
    Steel_Hashmap_Free(ticket_hashmap);
    close(client_socket);
    return NULL;
  }
  printf("info: client verification passed\n");
  // Receive client text for PDF convertion
  memset(buffer, 0, BUFFER_SIZE);
  read(client_socket, buffer, BUFFER_SIZE);
  printf("debug: client pdf text '%s'\n", buffer);
  // Convert to PDF
  char *pdf_data;
  size_t pdf_size;
  text_to_pdf(buffer, (unsigned char **)&pdf_data, &pdf_size);
  send(client_socket, &pdf_size, sizeof(size_t), 0);
  send(client_socket, pdf_data, pdf_size, 0);
  // Close client socket
  Steel_Hashmap_Free(ticket_hashmap);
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
