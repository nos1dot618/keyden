#include <arpa/inet.h>
#include <common.h>
#include <creds_parser.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define IP "127.0.0.1"
#define KDC_PORT 8080
#define CREDS_FILE SRC_DIR "creds/secret_keys.txt"

#define MAX_RESPONSE_SIZE 1024 * 8
#define MAX_FILE_PATH_SIZE 1024
#define MAX_MESSAGE_SIZE 1024

static State state = State_Unauthenticated;
static char *name = "alice";
static char *secret_key = NULL;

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

int main(int argc, char *argv[]) {
  if (argc > 1) {
    name = argv[1];
  }

  Steel_Hashmap *secret_key_hashmap = parse_file(CREDS_FILE);
  secret_key = (char *)Steel_Hashmap_Lookup(secret_key_hashmap, name);
  if (!secret_key) {
    printf("error: user '%s' not found in '%s' file\n", name, CREDS_FILE);
    exit(EXIT_FAILURE);
  }

  if (state == State_Unauthenticated) {
    char message[MAX_MESSAGE_SIZE] = {0};
    snprintf(message, sizeof(message), "state=%d,name=%s,secret_key=%s", state,
             name, secret_key);
    char *response = send_message(IP, KDC_PORT, message);
    printf("info: message from server '%s'\n", response);
    free(response);
  }

  Steel_Hashmap_Free(secret_key_hashmap);
  return EXIT_SUCCESS;
}
