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

#define BUFFER_SIZE 1024
#define MAX_RESPONSE_SIZE 1024 * 8
#define MAX_VALUE_SIZE 1024
#define MAX_CIPHER_SIZE 256

static Steel_Hashmap *secret_key_hashmap = NULL;
static Steel_Hashmap *iv_hashmap = NULL;
static Steel_Hashmap *nonce_hashmap = NULL;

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

  char *client_secret_key =
      strdup((char *)Steel_Hashmap_Lookup(secret_key_hashmap, name));
  if (!client_secret_key) {
    printf("error: user '%s' not found in '%s' file\n", name, KEYS_FILE);
    return NULL;
  }
  char *client_iv = strdup((char *)Steel_Hashmap_Lookup(iv_hashmap, name));
  if (!client_iv) {
    printf("error: user '%s' not found in '%s' file\n", name, IVS_FILE);
    return NULL;
  }

  char *response = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
  response[0] = 0;

  switch (state) {
  case State_Unauthenticated: {
    // Generate nonce for 'challenge response protocol'
    unsigned char nonce_bytes[MAX_VALUE_SIZE];
    keyden_gen_rand_key(nonce_bytes, KEY_SIZE);
    char *nonce = bin2hex(nonce_bytes, KEY_SIZE);
    // Store nonce for user in 'nonce_hashmap'
    Steel_Hashmap_Insert(nonce_hashmap, (void *)name, (void *)nonce);
    // Encrypt the response
    char *plain_response = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
    snprintf(plain_response, MAX_RESPONSE_SIZE, "state=%d,nonce=%s",
             State_Challenge_Initiated, nonce);
    response = encrypt_message_helper(name, plain_response, "");
    free(plain_response);
    free(nonce);
  } break;
  case State_Challenge_Initiated: {
    char *enc_nonce = Hashmap_Lookup_Or_Null(client_hashmap, "enc_nonce");
    if (!enc_nonce) {
      return NULL;
    }
    char *tag = Hashmap_Lookup_Or_Null(client_hashmap, "tag");
    if (!tag) {
      return NULL;
    }
    char *nonce =
        keyden_decrypt_wrapper(enc_nonce, tag, client_secret_key, client_iv);
    free(enc_nonce);
    free(tag);
    char *nonce_org = Hashmap_Lookup_Or_Null(nonce_hashmap, name);
    if (!nonce_org) {
      free(nonce);
      return NULL;
    }
    if (strcmp(nonce, nonce_org) != 0) {
      printf("error: nonce does not match\n");
      free(nonce);
      return NULL;
    } else {
      printf("info: challenge completed!\n");
    }
    free(nonce);
    // Generate random Shared Key between client and PrnSrv
    unsigned char shared_key_bytes[MAX_VALUE_SIZE];
    keyden_gen_rand_key(shared_key_bytes, KEY_SIZE);
    char *shared_key = bin2hex(shared_key_bytes, KEY_SIZE);
    // Generate Ticket for PrnSrv
    char *plain_response = (char *)malloc(sizeof(char) * MAX_RESPONSE_SIZE);
    snprintf(plain_response, MAX_RESPONSE_SIZE, "name=%s,shared_key=%s", name,
             shared_key);
    char *ticket = encrypt_message_helper("prnsrv", plain_response, "ticket_");
    printf("debug: %s\n", ticket);
    // Encrypt response
    snprintf(plain_response, MAX_RESPONSE_SIZE, "state=%d,shared_key=%s,%s",
             State_Challenge_Passed, shared_key, ticket);
    response = encrypt_message_helper(name, plain_response, "");
    free(plain_response);
    free(ticket);
    free(shared_key);
  } break;
  case State_Challenge_Passed:
  case State_Finish:
    break;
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
  Steel_Hashmap_Free(iv_hashmap);
  return 0;
}
