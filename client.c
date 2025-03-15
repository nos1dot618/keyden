#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define SERVER_IP "127.0.0.1"
#define PORT 8080
#define BUFFER_SIZE 1024

int main() {
  int sock;
  struct sockaddr_in server_addr;
  char buffer[BUFFER_SIZE] = {0};

  // Create socket
  if ((sock = socket(AF_INET, SOCK_STREAM, 0)) < 0) {
    perror("error: socket failed");
    exit(EXIT_FAILURE);
  }

  server_addr.sin_family = AF_INET;
  server_addr.sin_port = htons(PORT);

  // Convert IPv4 address from text to binary
  if (inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) <= 0) {
    perror("error: invalid address/address not supported");
    exit(EXIT_FAILURE);
  }

  // Connect to server
  if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
    perror("error: connection failed");
    exit(EXIT_FAILURE);
  }

  // Send message
  char *message = "hello from client";
  send(sock, message, strlen(message), 0);

  // Receive response
  read(sock, buffer, BUFFER_SIZE);
  printf("info: message from server '%s'\n", buffer);

  // Close socket
  close(sock);

  return 0;
}
